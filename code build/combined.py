from __future__ import annotations
"""Hash-chained, signed, anchorable audit log.

    hash_i = SHA-256( bytes(hash_{i-1}) || canonical_json({index, timestamp, data}) )

The genesis "previous hash" is 32 zero bytes.  The log is a JSON-Lines file, one
entry per line.  Signed checkpoints and published anchors let you detect a full
rewrite of the chain and truncation of its tail, which the chain alone cannot.
"""



import json
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from .cli import format_report
from .core import GENESIS_HASH, AuditLog, canonical_json, compute_hash
from .signing import ALGORITHMS, Signer

EVENTS = [
    {"actor": "alice", "action": "login", "ip": "10.0.0.5"},
    {"actor": "alice", "action": "create_invoice", "invoice": "INV-1001", "amount": 2500},
    {"actor": "bob", "action": "approve_invoice", "invoice": "INV-1001"},
    {"actor": "carol", "action": "payout", "invoice": "INV-1001", "amount": 2500, "to": "acct-77"},
    {"actor": "alice", "action": "logout"},
    {"actor": "dave", "action": "export_report", "report": "Q3"},
]


def _lines(path: Path):
    return path.read_bytes().split(b"\n")[:-1]


def _edit_one_line(path: Path, index: int, key: str, value) -> None:
    """Change a single field inside one log line, leaving the stored hashes alone."""
    lines = _lines(path)
    entry = json.loads(lines[index])
    entry["data"][key] = value
    lines[index] = canonical_json(entry)
    path.write_bytes(b"\n".join(lines) + b"\n")


def _rewrite_chain(path: Path, start: int, key: str, value) -> None:
    """The smart attacker: edit an entry, then recompute every hash from there on."""
    lines = _lines(path)
    prev = GENESIS_HASH if start == 0 else json.loads(lines[start - 1])["hash"]
    for i in range(start, len(lines)):
        e = json.loads(lines[i])
        if i == start:
            e["data"][key] = value
        e["prev_hash"] = prev
        e["hash"] = compute_hash(prev, {"index": e["index"], "timestamp": e["timestamp"], "data": e["data"]})
        prev = e["hash"]
        lines[i] = canonical_json(e)
    path.write_bytes(b"\n".join(lines) + b"\n")


def run_demo(workdir: Optional[str] = None, alg: str = "ed25519") -> int:
    assert alg in ALGORITHMS
    root = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="auditchain-demo-"))
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / "audit.log"
    cp_path = root / "audit.log.checkpoints"
    anchor_path = root / "anchor-medium" / "anchors.txt"  # stands in for paper / WORM storage / another host
    for p in (log_path, cp_path, anchor_path):
        p.unlink(missing_ok=True)

    print(f"== auditchain demo ({alg}) — working dir: {root}")
    signer = Signer.generate(alg)
    pub = signer.public_key
    pub_path = root / "audit_public_key.json"
    pub.save(pub_path)
    log = AuditLog(log_path)

    print("\n[1] write 4 entries, sign + publish the head, write 2 more, sign + publish again")
    for ev in EVENTS[:4]:
        log.append(ev)
    a1 = log.checkpoint(signer, cp_path, anchor_path)["anchor"]
    for ev in EVENTS[4:]:
        log.append(ev)
    a2 = log.checkpoint(signer, cp_path, anchor_path)["anchor"]
    print("    published anchors (print these / store them where the log host cannot edit them):")
    print("      " + a1)
    print("      " + a2)

    def full_verify(label: str) -> bool:
        print(f"\n    $ verify  ({label})")
        report = log.verify(pub, cp_path, anchor_path)
        format_report(report, log_path, out=lambda s: print("    " + s))
        return report.ok

    results = []
    print("\n[2] untouched log")
    results.append(("clean log verifies", full_verify("chain + signatures + anchors")))

    pristine = root / "audit.log.pristine"
    shutil.copy(log_path, pristine)

    print("\n[3] ATTACK A: change ONE field on ONE line (payout destination acct-77 -> acct-99)")
    _edit_one_line(log_path, 3, "to", "acct-99")
    results.append(("single-line edit is caught", not full_verify("chain + signatures + anchors")))

    print("\n[4] ATTACK B: smarter — edit that line AND recompute every later hash")
    shutil.copy(pristine, log_path)
    _rewrite_chain(log_path, 3, "to", "acct-99")
    rep = log.verify_chain()
    print("    $ verify  (hash chain only)")
    format_report(rep, log_path, out=lambda s: print("    " + s))
    print("    ^ the chain is internally consistent, so the chain ALONE cannot see this rewrite.")
    results.append(("chain-only misses a full rewrite (expected)", rep.ok))
    results.append(("signed checkpoints / anchors catch the rewrite", not full_verify("chain + signatures + anchors")))

    print("\n[5] ATTACK C: silently delete the last 2 entries")
    shutil.copy(pristine, log_path)
    path_lines = _lines(log_path)[:-2]
    log_path.write_bytes(b"\n".join(path_lines) + b"\n")
    results.append(("tail truncation is caught", not full_verify("chain + signatures + anchors")))

    shutil.copy(pristine, log_path)
    pristine.unlink()
    print("\n[6] original log restored")
    results.append(("restored log verifies again", full_verify("chain + signatures + anchors")))

    print("\n== summary")
    good = True
    for name, ok in results:
        print(f"   {'PASS' if ok else 'FAIL'}  {name}")
        good &= ok
    print(f"\nfiles left in {root} — try:  python -m auditchain verify {log_path} "
          f"--pubkey {pub_path} --anchors {anchor_path}")
    return 0 if good else 1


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
from typing import Any, Dict, List, Optional, Tuple, Union, Protocol

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]
try:  # Windows
    import msvcrt
except ImportError:
    msvcrt = None  # type: ignore[assignment]

# from .signing import PublicKey, Signer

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

"""Self-contained demo: build a log, tamper with it three ways, show the verifier catching each."""

import json
import shutil
import tempfile
from pathlib import Path
from typing import Optional

# from .cli import format_report
# from .core import GENESIS_HASH, AuditLog, canonical_json, compute_hash
# from .signing import ALGORITHMS, Signer

EVENTS = [
    {"actor": "alice", "action": "login", "ip": "10.0.0.5"},
    {"actor": "alice", "action": "create_invoice", "invoice": "INV-1001", "amount": 2500},
    {"actor": "bob", "action": "approve_invoice", "invoice": "INV-1001"},
    {"actor": "carol", "action": "payout", "invoice": "INV-1001", "amount": 2500, "to": "acct-77"},
    {"actor": "alice", "action": "logout"},
    {"actor": "dave", "action": "export_report", "report": "Q3"},
]


def _lines(path: Path):
    return path.read_bytes().split(b"\n")[:-1]


def _edit_one_line(path: Path, index: int, key: str, value) -> None:
    """Change a single field inside one log line, leaving the stored hashes alone."""
    lines = _lines(path)
    entry = json.loads(lines[index])
    entry["data"][key] = value
    lines[index] = canonical_json(entry)
    path.write_bytes(b"\n".join(lines) + b"\n")


def _rewrite_chain(path: Path, start: int, key: str, value) -> None:
    """The smart attacker: edit an entry, then recompute every hash from there on."""
    lines = _lines(path)
    prev = GENESIS_HASH if start == 0 else json.loads(lines[start - 1])["hash"]
    for i in range(start, len(lines)):
        e = json.loads(lines[i])
        if i == start:
            e["data"][key] = value
        e["prev_hash"] = prev
        e["hash"] = compute_hash(prev, {"index": e["index"], "timestamp": e["timestamp"], "data": e["data"]})
        prev = e["hash"]
        lines[i] = canonical_json(e)
    path.write_bytes(b"\n".join(lines) + b"\n")


def run_demo(workdir: Optional[str] = None, alg: str = "ed25519") -> int:
    assert alg in ALGORITHMS
    root = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="auditchain-demo-"))
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / "audit.log"
    cp_path = root / "audit.log.checkpoints"
    anchor_path = root / "anchor-medium" / "anchors.txt"  # stands in for paper / WORM storage / another host
    for p in (log_path, cp_path, anchor_path):
        p.unlink(missing_ok=True)

    print(f"== auditchain demo ({alg}) â€” working dir: {root}")
    signer = Signer.generate(alg)
    pub = signer.public_key
    pub_path = root / "audit_public_key.json"
    pub.save(pub_path)
    log = AuditLog(log_path)

    print("\n[1] write 4 entries, sign + publish the head, write 2 more, sign + publish again")
    for ev in EVENTS[:4]:
        log.append(ev)
    a1 = log.checkpoint(signer, cp_path, anchor_path)["anchor"]
    for ev in EVENTS[4:]:
        log.append(ev)
    a2 = log.checkpoint(signer, cp_path, anchor_path)["anchor"]
    print("    published anchors (print these / store them where the log host cannot edit them):")
    print("      " + a1)
    print("      " + a2)

    def full_verify(label: str) -> bool:
        print(f"\n    $ verify  ({label})")
        report = log.verify(pub, cp_path, anchor_path)
        format_report(report, log_path, out=lambda s: print("    " + s))
        return report.ok

    results = []
    print("\n[2] untouched log")
    results.append(("clean log verifies", full_verify("chain + signatures + anchors")))

    pristine = root / "audit.log.pristine"
    shutil.copy(log_path, pristine)

    print("\n[3] ATTACK A: change ONE field on ONE line (payout destination acct-77 -> acct-99)")
    _edit_one_line(log_path, 3, "to", "acct-99")
    results.append(("single-line edit is caught", not full_verify("chain + signatures + anchors")))

    print("\n[4] ATTACK B: smarter â€” edit that line AND recompute every later hash")
    shutil.copy(pristine, log_path)
    _rewrite_chain(log_path, 3, "to", "acct-99")
    rep = log.verify_chain()
    print("    $ verify  (hash chain only)")
    format_report(rep, log_path, out=lambda s: print("    " + s))
    print("    ^ the chain is internally consistent, so the chain ALONE cannot see this rewrite.")
    results.append(("chain-only misses a full rewrite (expected)", rep.ok))
    results.append(("signed checkpoints / anchors catch the rewrite", not full_verify("chain + signatures + anchors")))

    print("\n[5] ATTACK C: silently delete the last 2 entries")
    shutil.copy(pristine, log_path)
    path_lines = _lines(log_path)[:-2]
    log_path.write_bytes(b"\n".join(path_lines) + b"\n")
    results.append(("tail truncation is caught", not full_verify("chain + signatures + anchors")))

    shutil.copy(pristine, log_path)
    pristine.unlink()
    print("\n[6] original log restored")
    results.append(("restored log verifies again", full_verify("chain + signatures + anchors")))

    print("\n== summary")
    good = True
    for name, ok in results:
        print(f"   {'PASS' if ok else 'FAIL'}  {name}")
        good &= ok
    print(f"\nfiles left in {root} â€” try:  python -m auditchain verify {log_path} "
          f"--pubkey {pub_path} --anchors {anchor_path}")
    return 0 if good else 1

"""auditchain: tamper-evident audit log (hash chain + signed checkpoints + anchors)."""
# from .core import 

__version__ = "1.0.0"
__all__ = [
    "AuditLog", "Signer", "PublicKey", "Problem", "VerifyReport", "TamperError", "SigningError",
    "canonical_json", "compute_hash", "format_anchor", "GENESIS_HASH", "ALGORITHMS", "__version__",
]
"""Self-contained demo: build a log, tamper with it three ways, show the verifier catching each."""

import json
import shutil
import tempfile
from pathlib import Path
from typing import Optional

# from .cli import format_report
# from .core import GENESIS_HASH, AuditLog, canonical_json, compute_hash
# from .signing import ALGORITHMS, Signer

EVENTS = [
    {"actor": "alice", "action": "login", "ip": "10.0.0.5"},
    {"actor": "alice", "action": "create_invoice", "invoice": "INV-1001", "amount": 2500},
    {"actor": "bob", "action": "approve_invoice", "invoice": "INV-1001"},
    {"actor": "carol", "action": "payout", "invoice": "INV-1001", "amount": 2500, "to": "acct-77"},
    {"actor": "alice", "action": "logout"},
    {"actor": "dave", "action": "export_report", "report": "Q3"},
]


def _lines(path: Path):
    return path.read_bytes().split(b"\n")[:-1]


def _edit_one_line(path: Path, index: int, key: str, value) -> None:
    """Change a single field inside one log line, leaving the stored hashes alone."""
    lines = _lines(path)
    entry = json.loads(lines[index])
    entry["data"][key] = value
    lines[index] = canonical_json(entry)
    path.write_bytes(b"\n".join(lines) + b"\n")


def _rewrite_chain(path: Path, start: int, key: str, value) -> None:
    """The smart attacker: edit an entry, then recompute every hash from there on."""
    lines = _lines(path)
    prev = GENESIS_HASH if start == 0 else json.loads(lines[start - 1])["hash"]
    for i in range(start, len(lines)):
        e = json.loads(lines[i])
        if i == start:
            e["data"][key] = value
        e["prev_hash"] = prev
        e["hash"] = compute_hash(prev, {"index": e["index"], "timestamp": e["timestamp"], "data": e["data"]})
        prev = e["hash"]
        lines[i] = canonical_json(e)
    path.write_bytes(b"\n".join(lines) + b"\n")


def run_demo(workdir: Optional[str] = None, alg: str = "ed25519") -> int:
    assert alg in ALGORITHMS
    root = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="auditchain-demo-"))
    root.mkdir(parents=True, exist_ok=True)
    log_path = root / "audit.log"
    cp_path = root / "audit.log.checkpoints"
    anchor_path = root / "anchor-medium" / "anchors.txt"  # stands in for paper / WORM storage / another host
    for p in (log_path, cp_path, anchor_path):
        p.unlink(missing_ok=True)

    print(f"== auditchain demo ({alg}) â€” working dir: {root}")
    signer = Signer.generate(alg)
    pub = signer.public_key
    pub_path = root / "audit_public_key.json"
    pub.save(pub_path)
    log = AuditLog(log_path)

    print("\n[1] write 4 entries, sign + publish the head, write 2 more, sign + publish again")
    for ev in EVENTS[:4]:
        log.append(ev)
    a1 = log.checkpoint(signer, cp_path, anchor_path)["anchor"]
    for ev in EVENTS[4:]:
        log.append(ev)
    a2 = log.checkpoint(signer, cp_path, anchor_path)["anchor"]
    print("    published anchors (print these / store them where the log host cannot edit them):")
    print("      " + a1)
    print("      " + a2)

    def full_verify(label: str) -> bool:
        print(f"\n    $ verify  ({label})")
        report = log.verify(pub, cp_path, anchor_path)
        format_report(report, log_path, out=lambda s: print("    " + s))
        return report.ok

    results = []
    print("\n[2] untouched log")
    results.append(("clean log verifies", full_verify("chain + signatures + anchors")))

    pristine = root / "audit.log.pristine"
    shutil.copy(log_path, pristine)

    print("\n[3] ATTACK A: change ONE field on ONE line (payout destination acct-77 -> acct-99)")
    _edit_one_line(log_path, 3, "to", "acct-99")
    results.append(("single-line edit is caught", not full_verify("chain + signatures + anchors")))

    print("\n[4] ATTACK B: smarter â€” edit that line AND recompute every later hash")
    shutil.copy(pristine, log_path)
    _rewrite_chain(log_path, 3, "to", "acct-99")
    rep = log.verify_chain()
    print("    $ verify  (hash chain only)")
    format_report(rep, log_path, out=lambda s: print("    " + s))
    print("    ^ the chain is internally consistent, so the chain ALONE cannot see this rewrite.")
    results.append(("chain-only misses a full rewrite (expected)", rep.ok))
    results.append(("signed checkpoints / anchors catch the rewrite", not full_verify("chain + signatures + anchors")))

    print("\n[5] ATTACK C: silently delete the last 2 entries")
    shutil.copy(pristine, log_path)
    path_lines = _lines(log_path)[:-2]
    log_path.write_bytes(b"\n".join(path_lines) + b"\n")
    results.append(("tail truncation is caught", not full_verify("chain + signatures + anchors")))

    shutil.copy(pristine, log_path)
    pristine.unlink()
    print("\n[6] original log restored")
    results.append(("restored log verifies again", full_verify("chain + signatures + anchors")))

    print("\n== summary")
    good = True
    for name, ok in results:
        print(f"   {'PASS' if ok else 'FAIL'}  {name}")
        good &= ok
    print(f"\nfiles left in {root} â€” try:  python -m auditchain verify {log_path} "
          f"--pubkey {pub_path} --anchors {anchor_path}")
    return 0 if good else 1

"""Command line interface:  python -m auditchain <command> ..."""

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

# from .core import AuditLog, TamperError, VerifyReport
# from .signing import ALGORITHMS, PublicKey, Signer, SigningError

EXIT_OK, EXIT_TAMPERED, EXIT_ERROR = 0, 1, 2


def format_report(report: VerifyReport, log_path: Path, out=print) -> None:
    """Human-readable verification result."""
    if report.ok:
        out(f"verify: OK  ({report.entries} entries, head {report.head[:16] + '...' if report.head else 'n/a'}, "
            f"{report.checkpoints_verified} checkpoint(s), {report.anchors_verified} anchor(s) matched)")
        return
    first = report.first_problem
    out("verify: FAIL")
    if first.source == "chain" and first.index is not None:
        out(f"  FIRST BROKEN ENTRY: #{first.index} (line {first.index + 1} of {log_path})")
    out(f"  reason: {first.message}")
    for extra in report.problems[1:]:
        out(f"  also:   {extra}")


def _cmd_keygen(a: argparse.Namespace) -> int:
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    signer = Signer.generate(a.alg)
    priv, pub = out / "audit_signing_key.json", out / "audit_public_key.json"
    signer.save(priv, force=a.force)
    signer.public_key.save(pub)
    print(f"private key: {priv}  (keep secret, ideally off the logging host)")
    print(f"public key:  {pub}  (give this to whoever verifies)")
    print(f"algorithm:   {signer.alg}   key id: {signer.key_id}")
    return EXIT_OK


def _cmd_append(a: argparse.Namespace) -> int:
    if (a.json is None) == (a.text is None):
        print("error: give exactly one of --json or --text", file=sys.stderr)
        return EXIT_ERROR
    data = json.loads(a.json) if a.json is not None else {"message": a.text}
    entry = AuditLog(a.log).append(data)
    print(f"appended entry #{entry['index']}  hash {entry['hash']}")
    return EXIT_OK


def _cmd_checkpoint(a: argparse.Namespace) -> int:
    signer = Signer.load(a.key)
    res = AuditLog(a.log).checkpoint(signer, a.checkpoints, a.anchors)
    p = res["payload"]
    print(f"signed checkpoint: {p['count']} entries, head {p['head']}  ({p['alg']})")
    print("ANCHOR LINE (print it / publish it somewhere the log host cannot edit):")
    print(res["anchor"])
    if a.anchors:
        print(f"(also appended to {a.anchors})")
    return EXIT_OK


def _cmd_verify(a: argparse.Namespace) -> int:
    pub = PublicKey.load(a.pubkey) if a.pubkey else None
    report = AuditLog(a.log).verify(pub, a.checkpoints, a.anchors, strict=a.strict)
    format_report(report, Path(a.log))
    return EXIT_OK if report.ok else EXIT_TAMPERED


def _cmd_demo(a: argparse.Namespace) -> int:
#     from .demo import run_demo

    return run_demo(a.dir, a.alg)

ALGORITHMS = ("ed25519", "ecdsa", "rsa")

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="auditchain", description="Tamper-evident audit log.")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("keygen", help="create a signing key pair")
    s.add_argument("--alg", choices=ALGORITHMS, default="ed25519")
    s.add_argument("--out", default="keys")
    s.add_argument("--force", action="store_true", help="overwrite an existing private key")
    s.set_defaults(fn=_cmd_keygen)

    s = sub.add_parser("append", help="append an entry")
    s.add_argument("log")
    s.add_argument("--json", help='entry data as JSON, e.g. \'{"user":"alice"}\'')
    s.add_argument("--text", help="entry data as a plain message")
    s.set_defaults(fn=_cmd_append)

    s = sub.add_parser("checkpoint", help="sign the chain head and optionally publish an anchor line")
    s.add_argument("log")
    s.add_argument("--key", required=True, help="private key file from keygen")
    s.add_argument("--checkpoints", help="default: <log>.checkpoints")
    s.add_argument("--anchors", help="append the anchor line here (use a separate, write-once location)")
    s.set_defaults(fn=_cmd_checkpoint)

    s = sub.add_parser("verify", help="walk the chain; report the first broken entry")
    s.add_argument("log")
    s.add_argument("--pubkey", help="public key file (required if checkpoints exist)")
    s.add_argument("--checkpoints", help="default: <log>.checkpoints if present")
    s.add_argument("--anchors", help="file of published anchor lines")
    s.add_argument("--strict", action="store_true", help="require >=1 verified checkpoint and anchor")
    s.set_defaults(fn=_cmd_verify)

    s = sub.add_parser("demo", help="run the tamper-detection demo")
    s.add_argument("--dir", help="working directory (default: a fresh temp dir)")
    s.add_argument("--alg", choices=ALGORITHMS, default="ed25519", help="signature algorithm (default: ed25519)")
    s.set_defaults(fn=_cmd_demo)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args: argparse.Namespace = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except TamperError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_TAMPERED
    except (SigningError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR




from typing import Any, Dict, List, Optional, Tuple, Union, Protocol





class SigningError(Exception):
    """Raised when a signing or key operation fails."""


def _key_id(public_der: bytes) -> str:
    return hashlib.sha256(public_der).hexdigest()[:16]


try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
except ImportError:  # pragma: no cover - provide a clear runtime error
    InvalidSignature = None
    hashes = serialization = ec = ed25519 = padding = rsa = None


class PublicKey:
    def __init__(self, alg: str, key):
        if alg not in ALGORITHMS:
            raise SigningError(f"unsupported signing algorithm: {alg}")
        if key is None:
            raise SigningError("public key is missing")
        self.alg = alg
        self._key = key
        der = key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.key_id = _key_id(der)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            if self.alg == "ed25519":
                self._key.verify(signature, message)
            elif self.alg == "ecdsa":
                self._key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            else:
                self._key.verify(signature, message, padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH,
                ), hashes.SHA256())
            return True
        except (InvalidSignature, ValueError, TypeError):
            return False

    def save(self, path: PathLike) -> None:
        if serialization is None:
            raise SigningError("the 'cryptography' package is required")
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        der = self._key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        record = {
            "alg": self.alg,
            "key_id": self.key_id,
            "public_key": base64.b64encode(der).decode("ascii"),
        }
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(canonical_json(record).decode("utf-8") + "\n", encoding="utf-8")
        os.replace(tmp, p)

    @classmethod
    def load(cls, path: PathLike) -> "PublicKey":
        try:
            record = json.loads(Path(path).read_text(encoding="utf-8"))
            alg = record["alg"]
            der = base64.b64decode(record["public_key"], validate=True)
            if serialization is None:
                raise SigningError("the 'cryptography' package is required")
            key = serialization.load_der_public_key(der)
            public = cls(alg, key)
            if record.get("key_id") != public.key_id:
                raise SigningError("public key ID does not match its key data")
            return public
        except SigningError:
            raise
        except (OSError, json.JSONDecodeError, KeyError, ValueError, TypeError, binascii.Error) as exc:
            raise SigningError(f"cannot load public key {path}: {exc}") from exc


class Signer:
    def __init__(self, alg: str, private_key):
        if alg not in ALGORITHMS:
            raise SigningError(f"unsupported signing algorithm: {alg}")
        self.alg = alg
        self._key = private_key
        public_der = private_key.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.key_id = _key_id(public_der)
        self.public_key = PublicKey(alg, private_key.public_key())

    def sign(self, message: bytes) -> bytes:
        try:
            if self.alg == "ed25519":
                return self._key.sign(message)
            if self.alg == "ecdsa":
                return self._key.sign(message, ec.ECDSA(hashes.SHA256()))
            return self._key.sign(message, padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ), hashes.SHA256())
        except Exception as exc:
            raise SigningError(f"signing failed: {exc}") from exc

    def save(self, path: PathLike, force: bool = False) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        if p.exists() and not force:
            raise SigningError(f"private key already exists: {p} (use force=True to overwrite)")
        pem = self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        record = {
            "alg": self.alg,
            "key_id": self.key_id,
            "private_key": base64.b64encode(pem).decode("ascii"),
        }
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(canonical_json(record).decode("utf-8") + "\n", encoding="utf-8")
        os.replace(tmp, p)

    @classmethod
    def generate(cls, alg: str = "ed25519") -> "Signer":
        if serialization is None:
            raise SigningError("the 'cryptography' package is required")
        if alg == "ed25519":
            key = ed25519.Ed25519PrivateKey.generate()
        elif alg == "ecdsa":
            key = ec.generate_private_key(ec.SECP256R1())
        elif alg == "rsa":
            key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        else:
            raise SigningError(f"unsupported signing algorithm: {alg}")
        return cls(alg, key)

    @classmethod
    def load(cls, path: PathLike) -> "Signer":
        try:
            record = json.loads(Path(path).read_text(encoding="utf-8"))
            alg = record["alg"]
            pem = base64.b64decode(record["private_key"], validate=True)
            if serialization is None:
                raise SigningError("the 'cryptography' package is required")
            key = serialization.load_pem_private_key(pem, password=None)
            signer = cls(alg, key)
            if record.get("key_id") != signer.key_id:
                raise SigningError("private key ID does not match its key data")
            return signer
        except SigningError:
            raise
        except (OSError, json.JSONDecodeError, KeyError, ValueError, TypeError, binascii.Error) as exc:
            raise SigningError(f"cannot load private key {path}: {exc}") from exc

if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())