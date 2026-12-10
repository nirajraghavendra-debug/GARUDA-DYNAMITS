"""Verifiable assignments: salted Merkle commitment + hash-chained audit log.

The root is signed by >= THRESHOLD trustees *before* any bundle is distributed
and is published on independent channels. Afterwards nobody -- not even the
exam authority -- can change which paper a centre was given without breaking
the root, so blame cannot be re-assigned retrospectively.
"""
from __future__ import annotations
import json
import time
from . import crypto as K


# ------------------------------------------------------------------ Merkle
def leaf_hash(centre_id: int, content_commit: bytes, ct_hash: bytes, key_commit: bytes) -> bytes:
    return K.H(b"\x00leaf", centre_id.to_bytes(2, "big"), content_commit, ct_hash, key_commit)


def content_commit(salt: bytes, qids) -> bytes:
    return K.H(b"content", salt, b",".join(str(int(q)).encode() for q in sorted(qids)))


def _node(a: bytes, b: bytes) -> bytes:
    return K.H(b"\x01node", a, b)


class MerkleTree:
    def __init__(self, leaves: list[bytes]):
        self.levels = [list(leaves)]
        while len(self.levels[-1]) > 1:
            cur, nxt = self.levels[-1], []
            for i in range(0, len(cur), 2):
                nxt.append(_node(cur[i], cur[i + 1]) if i + 1 < len(cur) else cur[i])
            self.levels.append(nxt)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def proof(self, i: int) -> list[tuple[int, bytes]]:
        out = []
        for lvl in self.levels[:-1]:
            sib = i ^ 1
            if sib < len(lvl):
                out.append((i & 1, lvl[sib]))      # 1 => we are the right child
            i //= 2
        return out


def verify_proof(leaf: bytes, proof: list[tuple[int, bytes]], root: bytes) -> bool:
    h = leaf
    for side, sib in proof:
        h = _node(sib, h) if side else _node(h, sib)
    return h == root


def root_statement(exam_id: bytes, root: bytes, release_time: int, n_centres: int) -> bytes:
    return K.H(b"root-stmt", exam_id, root, release_time.to_bytes(8, "big"), n_centres.to_bytes(4, "big"))


# --------------------------------------------------------------- audit log
class AuditLog:
    """Append-only, hash-chained. Truncation/edit/reorder breaks verification."""

    def __init__(self):
        self.entries: list[dict] = []

    def append(self, event: str, data: dict, ts: float | None = None) -> str:
        prev = self.entries[-1]["hash"] if self.entries else "00" * 32
        e = {"seq": len(self.entries), "ts": ts if ts is not None else time.time(),
             "event": event, "data": data, "prev": prev}
        e["hash"] = K.H(json.dumps({k: e[k] for k in ("seq", "ts", "event", "data", "prev")},
                                   sort_keys=True).encode()).hex()
        self.entries.append(e)
        return e["hash"]

    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else "00" * 32

    def verify(self, expected_head: str | None = None) -> bool:
        prev = "00" * 32
        for i, e in enumerate(self.entries):
            if e["seq"] != i or e["prev"] != prev:
                return False
            h = K.H(json.dumps({k: e[k] for k in ("seq", "ts", "event", "data", "prev")},
                               sort_keys=True).encode()).hex()
            if h != e["hash"]:
                return False
            prev = h
        return expected_head is None or prev == expected_head
