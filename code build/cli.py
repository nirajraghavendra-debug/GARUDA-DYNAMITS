"""Command line interface:  python -m auditchain <command> ..."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .core import AuditLog, TamperError, VerifyReport
from .signing import ALGORITHMS, PublicKey, Signer, SigningError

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
    from .demo import run_demo

    return run_demo(a.dir, a.alg)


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
    s.add_argument("--alg", choices=ALGORITHMS, default="ed25519")
    s.set_defaults(fn=_cmd_demo)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except TamperError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_TAMPERED
    except (SigningError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

