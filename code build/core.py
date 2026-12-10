"""Hash-chained, signed, anchorable audit log.

    hash_i = SHA-256( bytes(hash_{i-1}) || canonical_json({index, timestamp, data}) )

The genesis "previous hash" is 32 zero bytes.  The log is a JSON-Lines file, one
entry per line.  Signed checkpoints and published anchors let you detect a full
rewrite of the chain and truncation of its tail, which the chain alone cannot.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
try:  # Windows
    import msvcrt
except ImportError:
    msvcrt = None  # type: ignore[assignment]

from .signing import PublicKey, Signer

PathLike = Union[str, os.PathLike]

GENESIS_HASH = "00" * 32
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ENTRY_KEYS = frozenset({"index", "timestamp", "data", "prev_hash", "hash"})
_CHECKPOINT_KEYS = frozenset({"version", "alg", "key_id", "count", "head", "timestamp"})
_ANCHOR_RE = re.compile(
    r"^AUDITCHAIN-ANCHOR v1 time=(\S+) count=(\d+) head=([0-9a-f]{64}) alg=(\S+) key=([0-9a-f]{16})$"
)


# --------------------------------------------------------------------------- hashing
def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8, no NaN/Infinity.

    Note: floats are serialised with Python's repr.  If another language must
    re-verify the chain, store money/measurements as strings or integers.
    """
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def compute_hash(prev_hash_hex: str, core: Dict[str, Any]) -> str:
    """hash_i = SHA-256(hash_{i-1} || canonical_json(entry_i)); `core` = index/timestamp/data."""
    return hashlib.sha256(bytes.fromhex(prev_hash_hex) + canonical_json(core)).hexdigest()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


# --------------------------------------------------------------------------- results
@dataclass(frozen=True)
class Problem:
    kind: str  # malformed | index | link | hash | checkpoint | anchor | truncated | rewritten | strict
    message: str
    index: Optional[int] = None  # entry index the problem is attributed to
    source: str = "chain"  # chain | checkpoint | anchor

    def __str__(self) -> str:
        where = f"entry {self.index}: " if self.index is not None else ""
        return f"[{self.source}] {where}{self.message}"


@dataclass
class VerifyReport:
    entries: int = 0  # entries that passed the chain walk
    head: Optional[str] = None  # hash of the last good entry
    problems: List[Problem] = field(default_factory=list)
    checkpoints_verified: int = 0
    anchors_verified: int = 0

    @property
    def ok(self) -> bool:
        return not self.problems

    @property
    def first_problem(self) -> Optional[Problem]:
        for p in self.problems:  # chain problems are appended first
            return p
        return None


class TamperError(Exception):
    def __init__(self, problem: Problem):
        super().__init__(str(problem))
        self.problem = problem


def format_anchor(payload: Dict[str, Any]) -> str:
    """One printable line; publish it somewhere the log's host cannot modify."""
    return (
        f"AUDITCHAIN-ANCHOR v1 time={payload['timestamp']} count={payload['count']} "
        f"head={payload['head']} alg={payload['alg']} key={payload['key_id']}"
    )


# --------------------------------------------------------------------------- entry checking
def _check_entry(raw: bytes, pos: int, prev: str) -> Tuple[Optional[str], Optional[Problem]]:
    """Validate the entry on line `pos` (0-based). Returns (its hash, None) or (None, problem)."""
    line = raw[:-1] if raw.endswith(b"\n") else raw
    try:
        entry = json.loads(line.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        return None, Problem("malformed", f"line {pos + 1} is not valid JSON ({exc})", pos)
    if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
        return None, Problem(
            "malformed", f"line {pos + 1} must contain exactly the fields {sorted(_ENTRY_KEYS)}", pos
        )
    idx = entry["index"]
    if type(idx) is not int or idx != pos:
        return None, Problem(
            "index",
            f"expected index {pos} but found {idx!r}: an entry was removed, inserted or reordered",
            pos,
        )
    if entry["prev_hash"] != prev:
        return None, Problem(
            "link",
            "prev_hash does not match the preceding entry: the previous entry was altered "
            "(and its hash recomputed), or entries were removed or reordered",
            pos,
        )
    ts = entry["timestamp"]
    if not isinstance(ts, str) or not isinstance(entry["hash"], str):
        return None, Problem("malformed", f"line {pos + 1} has a wrongly typed field", pos)
    try:
        expected = compute_hash(prev, {"index": idx, "timestamp": ts, "data": entry["data"]})
    except (ValueError, TypeError) as exc:
        return None, Problem("malformed", f"entry data cannot be canonicalised ({exc})", pos)
    if entry["hash"] != expected:
        return None, Problem("hash", "stored hash does not match the entry's content: the entry was modified", pos)
    return expected, None


# --------------------------------------------------------------------------- the log
class AuditLog:
    """Append-only, hash-chained JSON-Lines log."""

    def __init__(self, path: PathLike):
        self.path = Path(path)
        self._tlock = threading.Lock()

    # -- default sidecar locations
    @property
    def default_checkpoints_path(self) -> Path:
        return Path(str(self.path) + ".checkpoints")

    # -- locking
    @contextmanager
    def _locked(self):
        with self._tlock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            lock = open(str(self.path) + ".lock", "a+b")
            try:
                if fcntl is not None:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
                elif msvcrt is not None:  # pragma: no cover
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
                yield
            finally:
                try:
                    if fcntl is not None:
                        fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
                    elif msvcrt is not None:  # pragma: no cover
                        lock.seek(0)
                        msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                finally:
                    lock.close()

    # -- reading the tail
    def _last_line(self) -> Optional[bytes]:
        if not self.path.exists():
            return None
        with open(self.path, "rb") as f:
            pos = f.seek(0, os.SEEK_END)
            if pos == 0:
                return None
            buf = b""
            while pos > 0:
                step = min(8192, pos)
                pos -= step
                f.seek(pos)
                buf = f.read(step) + buf
                if b"\n" in buf.rstrip(b"\n"):
                    break
        return buf.rstrip(b"\n").rsplit(b"\n", 1)[-1]

    def _tail(self) -> Tuple[int, str]:
        """(next index, previous hash). Refuses to extend a visibly damaged last entry."""
        last = self._last_line()
        if last is None:
            return 0, GENESIS_HASH
        try:
            entry = json.loads(last.decode("utf-8"))
            if not isinstance(entry, dict) or set(entry) != _ENTRY_KEYS:
                raise ValueError("wrong fields")
            if type(entry["index"]) is not int or not _HEX64.match(str(entry["prev_hash"])):
                raise ValueError("bad index or prev_hash")
            expected = compute_hash(
                entry["prev_hash"],
                {"index": entry["index"], "timestamp": entry["timestamp"], "data": entry["data"]},
            )
            if entry["hash"] != expected:
                raise ValueError("hash mismatch")
        except (ValueError, TypeError, UnicodeDecodeError) as exc:
            raise TamperError(
                Problem("hash", f"last entry of {self.path} is damaged ({exc}); refusing to append", None)
            ) from exc
        return entry["index"] + 1, entry["hash"]

    def _ends_with_newline(self) -> bool:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return True
        with open(self.path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            return f.read(1) == b"\n"

    # -- writing
    def append(self, data: Any, *, timestamp: Optional[str] = None) -> Dict[str, Any]:
        """Append one entry. `data` must be JSON-serialisable. Returns the stored entry."""
        with self._locked():
            index, prev = self._tail()
            core = {"index": index, "timestamp": timestamp or _now(), "data": data}
            entry = dict(core, prev_hash=prev, hash=compute_hash(prev, core))
            line = canonical_json(entry) + b"\n"  # raises before touching the file if data is bad
            prefix = b"" if self._ends_with_newline() else b"\n"
            with open(self.path, "ab") as f:
                f.write(prefix + line)
                f.flush()
                os.fsync(f.fileno())
            return entry

    # -- verification
    def _walk(self) -> Tuple[List[str], Optional[Problem]]:
        hashes: List[str] = []
        prev = GENESIS_HASH
        if not self.path.exists():
            return hashes, None
        with open(self.path, "rb") as f:
            for pos, raw in enumerate(f):
                h, problem = _check_entry(raw, pos, prev)
                if problem is not None:
                    return hashes, problem
                hashes.append(h)  # type: ignore[arg-type]
                prev = h  # type: ignore[assignment]
        return hashes, None

    def verify_chain(self) -> VerifyReport:
        """Walk the chain only (no signatures/anchors). Reports the first broken entry."""
        hashes, problem = self._walk()
        report = VerifyReport(entries=len(hashes), head=hashes[-1] if hashes else None)
        if problem:
            report.problems.append(problem)
        return report

    def verify(
        self,
        public_key: Optional[PublicKey] = None,
        checkpoints_path: Optional[PathLike] = None,
        anchors_path: Optional[PathLike] = None,
        strict: bool = False,
    ) -> VerifyReport:
        """Full verification: chain + signed checkpoints + published anchors.

        * `checkpoints_path` defaults to "<log>.checkpoints" if that file exists.
        * If checkpoints exist, `public_key` is required (ValueError otherwise) so that
          signatures are never silently skipped.
        * `strict=True` additionally requires at least one verified checkpoint and anchor.
        """
        explicit_cp = checkpoints_path is not None
        cp_path = Path(checkpoints_path) if explicit_cp else self.default_checkpoints_path
        if explicit_cp and not cp_path.exists():
            raise ValueError(f"checkpoints file not found: {cp_path}")
        if anchors_path is not None and not Path(anchors_path).exists():
            raise ValueError(f"anchors file not found: {anchors_path}")
        if cp_path.exists() and public_key is None:
            raise ValueError(f"{cp_path} exists but no public key was given; signatures cannot be checked")

        hashes, chain_problem = self._walk()
        report = VerifyReport(entries=len(hashes), head=hashes[-1] if hashes else None)
        if chain_problem:
            report.problems.append(chain_problem)

        def check_against_chain(count: int, head: str, source: str, where: str) -> None:
            if count < 1:
                report.problems.append(Problem(source, f"{where}: count must be >= 1", None, source))
            elif count - 1 < len(hashes):
                if hashes[count - 1] != head:
                    report.problems.append(Problem(
                        "rewritten",
                        f"{where} pins entry {count - 1} to {head[:16]}..., but the log has "
                        f"{hashes[count - 1][:16]}...: history at or before this entry was rewritten",
                        count - 1, source))
                    return
                if source == "checkpoint":
                    report.checkpoints_verified += 1
                else:
                    report.anchors_verified += 1
            elif chain_problem is None:
                report.problems.append(Problem(
                    "truncated",
                    f"{where} records {count} entries but the log only has {len(hashes)}: "
                    f"entries were cut from the end",
                    len(hashes), source))
            # else: the chain is already broken before this point; nothing more to compare

        if cp_path.exists():
            assert public_key is not None
            last_count = 0
            with open(cp_path, "rb") as f:
                for ln, raw in enumerate(f, 1):
                    where = f"checkpoint line {ln}"
                    try:
                        rec = json.loads(raw.decode("utf-8"))
                        payload, sig = rec["payload"], base64.b64decode(rec["signature"], validate=True)
                        if set(rec) != {"payload", "signature"} or set(payload) != _CHECKPOINT_KEYS:
                            raise ValueError("unexpected fields")
                        count, head = payload["count"], payload["head"]
                        if type(count) is not int or not isinstance(head, str) or not _HEX64.match(head):
                            raise ValueError("bad count/head")
                    except (ValueError, KeyError, TypeError, UnicodeDecodeError, binascii.Error) as exc:
                        report.problems.append(Problem("checkpoint", f"{where} is malformed ({exc})", None, "checkpoint"))
                        continue
                    if payload["alg"] != public_key.alg or payload["key_id"] != public_key.key_id:
                        report.problems.append(Problem(
                            "checkpoint", f"{where} was not made by the supplied public key", None, "checkpoint"))
                        continue
                    if not public_key.verify(canonical_json(payload), sig):
                        report.problems.append(Problem(
                            "checkpoint", f"{where} has an INVALID signature (forged or edited)", None, "checkpoint"))
                        continue
                    if count < last_count:
                        report.problems.append(Problem(
                            "checkpoint", f"{where} has a smaller count than an earlier checkpoint", None, "checkpoint"))
                    last_count = max(last_count, count)
                    check_against_chain(count, head, "checkpoint", where)

        if anchors_path is not None:
            last_count = 0
            with open(anchors_path, "r", encoding="utf-8") as f:
                for ln, text in enumerate(f, 1):
                    text = text.strip()
                    if not text or text.startswith("#"):
                        continue
                    where = f"anchor line {ln}"
                    m = _ANCHOR_RE.match(text)
                    if not m:
                        report.problems.append(Problem("anchor", f"{where} is malformed", None, "anchor"))
                        continue
                    count, head = int(m.group(2)), m.group(3)
                    if count < last_count:
                        report.problems.append(Problem(
                            "anchor", f"{where} has a smaller count than an earlier anchor", None, "anchor"))
                    last_count = max(last_count, count)
                    check_against_chain(count, head, "anchor", where)

        if strict and report.ok:
            if report.checkpoints_verified == 0:
                report.problems.append(Problem("strict", "strict mode: no verified checkpoint", None, "checkpoint"))
            if report.anchors_verified == 0:
                report.problems.append(Problem("strict", "strict mode: no verified anchor", None, "anchor"))
        return report

    # -- checkpoints & anchors
    def checkpoint(
        self,
        signer: Signer,
        checkpoints_path: Optional[PathLike] = None,
        anchors_path: Optional[PathLike] = None,
    ) -> Dict[str, Any]:
        """Sign the current chain head and (optionally) append an anchor line elsewhere.

        The chain is fully verified first: a checkpoint never blesses a tampered log.
        Returns {"payload", "signature", "anchor"}.
        """
        cp_path = Path(checkpoints_path) if checkpoints_path else self.default_checkpoints_path
        with self._locked():
            hashes, problem = self._walk()
            if problem:
                raise TamperError(problem)
            if not hashes:
                raise ValueError("cannot checkpoint an empty log")
            payload = {
                "version": 1,
                "alg": signer.alg,
                "key_id": signer.key_id,
                "count": len(hashes),
                "head": hashes[-1],
                "timestamp": _now(),
            }
            signature = base64.b64encode(signer.sign(canonical_json(payload))).decode("ascii")
            _append_line(cp_path, canonical_json({"payload": payload, "signature": signature}).decode("utf-8"))
            anchor = format_anchor(payload)
            if anchors_path:
                _append_line(Path(anchors_path), anchor)
        return {"payload": payload, "signature": signature, "anchor": anchor}


def _append_line(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    needs_nl = path.exists() and path.stat().st_size > 0
    if needs_nl:
        with open(path, "rb") as f:
            f.seek(-1, os.SEEK_END)
            needs_nl = f.read(1) != b"\n"
    with open(path, "ab") as f:
        f.write((b"\n" if needs_nl else b"") + text.encode("utf-8") + b"\n")
        f.flush()
        os.fsync(f.fileno())

