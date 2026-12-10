#!/usr/bin/env python3
"""Secure backup/recovery demo: AES-256-GCM, Shamir shares, audit chain, offline sync."""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Iterable

try:
    from Crypto.Cipher import AES
    from Crypto.Protocol.SecretSharing import Shamir
    from Crypto.Protocol.KDF import HKDF
    from Crypto.Hash import SHA256
except ImportError as exc:
    raise SystemExit(
        "Missing dependency. Install it with: python -m pip install pycryptodome"
    ) from exc

MAGIC = b"SBK1"
NONCE_SIZE = 12
TAG_SIZE = 16
KEY_SIZE = 32  # AES-256
SHAMIR_SECRET_SIZE = 16  # PyCryptodome Shamir supports 16-byte secrets


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def connect_db(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def initialize_database(path: Path) -> None:
    with connect_db(path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                centre_id TEXT NOT NULL,
                centre_seq INTEGER NOT NULL,
                payload_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                UNIQUE(centre_id, centre_seq)
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_json TEXT NOT NULL,
                previous_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS sync_cursors (
                centre_id TEXT PRIMARY KEY,
                last_seq INTEGER NOT NULL
            );
        """)


def audit_append(db: sqlite3.Connection, action: str, details: dict) -> None:
    row = db.execute("SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1").fetchone()
    previous = row["event_hash"] if row else "0" * 64
    event = {"action": action, "details": details, "timestamp": time.time()}
    event_json = canonical_json(event).decode("utf-8")
    digest = hashlib.sha256(previous.encode("ascii") + b"\n" + event_json.encode("utf-8")).hexdigest()
    db.execute(
        "INSERT INTO audit_events(event_json, previous_hash, event_hash) VALUES (?, ?, ?)",
        (event_json, previous, digest),
    )


def verify_audit_chain(db: sqlite3.Connection) -> tuple[bool, str]:
    previous = "0" * 64
    rows = db.execute("SELECT id, event_json, previous_hash, event_hash FROM audit_events ORDER BY id").fetchall()
    for row in rows:
        if row["previous_hash"] != previous:
            return False, f"Audit chain broken at event id {row['id']}: previous hash mismatch"
        expected = hashlib.sha256(previous.encode("ascii") + b"\n" + row["event_json"].encode("utf-8")).hexdigest()
        if not hmac.compare_digest(expected, row["event_hash"]):
            return False, f"Audit chain broken at event id {row['id']}: event hash mismatch"
        previous = row["event_hash"]
    return True, f"Audit chain valid ({len(rows)} events)"


def create_backup(db_path: Path, backup_path: Path, shares_dir: Path, threshold: int, trustees: int) -> None:
    if not db_path.exists():
        raise FileNotFoundError(f"Database does not exist: {db_path}")
    if not (2 <= threshold <= trustees <= 255):
        raise ValueError("Require 2 <= threshold <= trustees <= 255")

    # Use SQLite's online backup API to obtain a consistent snapshot.
    with tempfile.TemporaryDirectory(prefix="db-snapshot-") as tmp:
        snapshot = Path(tmp) / "snapshot.sqlite3"
        source = sqlite3.connect(db_path)
        destination = sqlite3.connect(snapshot)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()
        plaintext = snapshot.read_bytes()

    shamir_secret = os.urandom(SHAMIR_SECRET_SIZE)
    salt = os.urandom(16)
    key = HKDF(shamir_secret, KEY_SIZE, salt, SHA256)
    nonce = os.urandom(NONCE_SIZE)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(MAGIC)  # authenticate the file format marker
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    backup_path.parent.mkdir(parents=True, exist_ok=True)
    backup_path.write_bytes(MAGIC + salt + nonce + tag + ciphertext)

    shares = Shamir.split(threshold, trustees, shamir_secret)
    if shares_dir.exists():
        shutil.rmtree(shares_dir)
    shares_dir.mkdir(parents=True)
    for index, share in shares:
        # Each share is stored separately, one file per trustee.
        (shares_dir / f"trustee_{index:03d}.share").write_text(
            json.dumps({"index": index, "share_hex": share.hex()}), encoding="utf-8"
        )
    print(f"Encrypted backup written: {backup_path}")
    print(f"Trustee shares written: {shares_dir} ({trustees} shares; {threshold} required)")


def load_trustee_shares(shares_dir: Path, trustee_ids: Iterable[int] | None = None) -> list[tuple[int, bytes]]:
    selected = set(trustee_ids) if trustee_ids is not None else None
    shares: list[tuple[int, bytes]] = []
    for path in sorted(shares_dir.glob("trustee_*.share")):
        data = json.loads(path.read_text(encoding="utf-8"))
        index = int(data["index"])
        if selected is None or index in selected:
            shares.append((index, bytes.fromhex(data["share_hex"])))
    if selected is not None and len(shares) != len(selected):
        raise ValueError("One or more requested trustee share files are missing")
    return shares


def restore_backup(backup_path: Path, shares_dir: Path, destination_db: Path, trustee_ids: Iterable[int] | None = None) -> None:
    blob = backup_path.read_bytes()
    if len(blob) < len(MAGIC) + 16 + NONCE_SIZE + TAG_SIZE or blob[:4] != MAGIC:
        raise ValueError("Invalid or truncated backup file")
    salt = blob[4:20]
    nonce = blob[20:20 + NONCE_SIZE]
    tag = blob[20 + NONCE_SIZE:20 + NONCE_SIZE + TAG_SIZE]
    ciphertext = blob[20 + NONCE_SIZE + TAG_SIZE:]

    shares = load_trustee_shares(shares_dir, trustee_ids)
    if len(shares) < 2:
        raise ValueError("At least two trustee shares are required")
    shamir_secret = Shamir.combine(shares)
    if len(shamir_secret) != SHAMIR_SECRET_SIZE:
        raise ValueError("Recovered Shamir secret has an unexpected length")
    key = HKDF(shamir_secret, KEY_SIZE, salt, SHA256)

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_SIZE)
    cipher.update(MAGIC)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)  # raises if altered/wrong key
    destination_db.parent.mkdir(parents=True, exist_ok=True)
    temp_path = destination_db.with_suffix(destination_db.suffix + ".restoring")
    temp_path.write_bytes(plaintext)
    # Validate that the restored file is a readable SQLite database before replacing destination.
    check = sqlite3.connect(temp_path)
    try:
        check.execute("PRAGMA quick_check").fetchone()
        check.execute("SELECT COUNT(*) FROM audit_events").fetchone()
    finally:
        check.close()
    os.replace(temp_path, destination_db)
    print(f"Database restored and authenticated: {destination_db}")


class OfflineQueue:
    """Durable centre-side queue; sequence numbers are monotonic per centre."""
    def __init__(self, path: Path, centre_id: str):
        self.path = path
        self.centre_id = centre_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS queue (centre_id TEXT NOT NULL, seq INTEGER NOT NULL, payload_json TEXT NOT NULL, PRIMARY KEY(centre_id, seq))")

    def enqueue(self, payload: dict) -> int:
        with sqlite3.connect(self.path) as db:
            row = db.execute("SELECT COALESCE(MAX(seq), 0) FROM queue WHERE centre_id=?", (self.centre_id,)).fetchone()
            seq = int(row[0]) + 1
            db.execute("INSERT INTO queue VALUES (?, ?, ?)", (self.centre_id, seq, canonical_json(payload).decode("utf-8")))
            return seq

    def pending(self) -> list[tuple[int, dict]]:
        with sqlite3.connect(self.path) as db:
            rows = db.execute("SELECT seq, payload_json FROM queue WHERE centre_id=? ORDER BY seq", (self.centre_id,)).fetchall()
        return [(int(seq), json.loads(payload)) for seq, payload in rows]

    def acknowledge(self, seqs: Iterable[int]) -> None:
        with sqlite3.connect(self.path) as db:
            db.executemany("DELETE FROM queue WHERE centre_id=? AND seq=?", [(self.centre_id, s) for s in seqs])


def sync_queue(queue: OfflineQueue, central_db_path: Path) -> int:
    """Apply pending events once; (centre_id, seq) uniqueness makes retries idempotent."""
    applied = 0
    acknowledged: list[int] = []
    with connect_db(central_db_path) as db:
        for seq, payload in queue.pending():
            existing = db.execute("SELECT 1 FROM records WHERE centre_id=? AND centre_seq=?", (queue.centre_id, seq)).fetchone()
            if existing:
                # Already committed in an earlier attempt; safe to acknowledge after this transaction.
                acknowledged.append(seq)
                continue
            db.execute(
                "INSERT INTO records(centre_id, centre_seq, payload_json, created_at) VALUES (?, ?, ?, ?)",
                (queue.centre_id, seq, canonical_json(payload).decode("utf-8"), time.time()),
            )
            audit_append(db, "record_synced", {"centre_id": queue.centre_id, "sequence": seq})
            db.execute(
                "INSERT INTO sync_cursors(centre_id, last_seq) VALUES (?, ?) "
                "ON CONFLICT(centre_id) DO UPDATE SET last_seq=MAX(last_seq, excluded.last_seq)",
                (queue.centre_id, seq),
            )
            applied += 1
            acknowledged.append(seq)
    # Only remove queued events after the central transaction has committed.
    queue.acknowledge(acknowledged)
    return applied


def demo(workdir: Path) -> None:
    workdir.mkdir(parents=True, exist_ok=True)
    db_path = workdir / "centre.sqlite3"
    backup_path = workdir / "backup" / "snapshot.sbk"
    shares_dir = workdir / "trustees"
    queue_path = workdir / "offline" / "centre_queue.sqlite3"

    for path in (db_path, backup_path, queue_path):
        if path.exists():
            path.unlink()
    if shares_dir.exists():
        shutil.rmtree(shares_dir)

    print("[1/7] Creating database and audit log")
    initialize_database(db_path)
    with connect_db(db_path) as db:
        audit_append(db, "database_initialized", {"centre_id": "CENTRE-01"})

    print("[2/7] Simulating offline centre and queuing records")
    queue = OfflineQueue(queue_path, "CENTRE-01")
    queue.enqueue({"patient_ref": "P-1001", "status": "registered"})
    queue.enqueue({"patient_ref": "P-1002", "status": "sample_collected"})
    print(f"Queued {len(queue.pending())} records while offline")

    print("[3/7] Reconnecting and synchronizing (idempotent)")
    first_sync = sync_queue(queue, db_path)
    second_sync = sync_queue(queue, db_path)  # retry must not duplicate
    print(f"Applied on first sync: {first_sync}; applied on retry: {second_sync}")

    print("[4/7] Creating encrypted backup and splitting key among trustees")
    create_backup(db_path, backup_path, shares_dir, threshold=3, trustees=5)

    print("[5/7] Deleting original database")
    db_path.unlink()
    if db_path.exists():
        raise RuntimeError("Database deletion failed")
    print("Original database deleted")

    print("[6/7] Restoring with three trustee shares")
    restore_backup(backup_path, shares_dir, db_path, trustee_ids=[1, 3, 5])

    print("[7/7] Verifying audit chain and restored records")
    with connect_db(db_path) as db:
        ok, message = verify_audit_chain(db)
        record_count = db.execute("SELECT COUNT(*) FROM records").fetchone()[0]
        audit_count = db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        duplicates = db.execute("SELECT COUNT(*) FROM (SELECT centre_id, centre_seq, COUNT(*) c FROM records GROUP BY centre_id, centre_seq HAVING c > 1)").fetchone()[0]
    print(message)
    print(f"Restored records: {record_count}; audit events: {audit_count}; duplicate sequence groups: {duplicates}")
    if not ok or record_count != 2 or duplicates != 0:
        raise RuntimeError("DEMO FAILED: integrity or idempotency check failed")
    print("\nSUCCESS: backup, database deletion, trustee-based restore, audit verification, and idempotent sync all passed.")
    print(f"Demo files are in: {workdir.resolve()}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workdir", type=Path, default=Path("secure_backup_demo_data"), help="Directory for demo database, backup, shares, and queue")
    args = parser.parse_args()
    demo(args.workdir)


if __name__ == "__main__":
    main()

