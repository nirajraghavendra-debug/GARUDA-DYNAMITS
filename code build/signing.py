"""Self-contained demo: build a log, tamper with it three ways, show the verifier catching each."""
from __future__ import annotations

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

