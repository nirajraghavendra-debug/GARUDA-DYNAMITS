"""Setup ceremony, trustees, relays and centres.

Paper key for centre c   =  HKDF( K_c || U || CS_c )
  K_c  : random per-centre secret, Shamir-split 3-of-5 among trustees
  U    : exam-wide value locked in an RSW time-lock puzzle (trapdoor destroyed)
  CS_c : centre credential secret (smart-card / sealed envelope), never leaves
         the centre -- so an intercepted release message is useless to anyone else

So opening centre c's paper needs ALL of
  (1) >= 3 trustee approvals (multi-authority)           -> collective authorisation
  (2) the time-lock value U                              -> time-bound, even vs. 3 colluding trustees
  (3) the centre's own credential                        -> centre-specific access
"""
from __future__ import annotations
import json
import os
import struct
from dataclasses import dataclass, field
import numpy as np
from cryptography.exceptions import InvalidTag
from . import config as C
from . import crypto as K
from . import ledger as L
from .bank import Bank

ENTRY_LEN = 1 + 16 + 8          # trustee idx | share | tag
HEADER_LEN = 1 + 2 + 4 + 16     # ver | centre | release_time | U


class EarlyRelease(Exception):
    pass


class ReleaseError(Exception):
    pass


# --------------------------------------------------------------- payload
def build_payload(centre_id: int, release_time: int, U: bytes, entries: list[bytes]) -> bytes:
    """Untrusted relay assembles this from >=3 trustee entries. <=148 bytes."""
    p = struct.pack(">BHI", 1, centre_id, release_time) + U + b"".join(entries)
    assert len(p) <= C.MAX_OFFLINE_PAYLOAD, len(p)
    return p


def parse_payload(p: bytes):
    if len(p) < HEADER_LEN + ENTRY_LEN or (len(p) - HEADER_LEN) % ENTRY_LEN:
        raise ReleaseError("malformed payload")
    ver, cid, T = struct.unpack(">BHI", p[:7])
    if ver != 1:
        raise ReleaseError("bad version")
    U = p[7:23]
    ents = [p[23 + i * ENTRY_LEN: 23 + (i + 1) * ENTRY_LEN] for i in range((len(p) - 23) // ENTRY_LEN)]
    return cid, T, U, ents


# --------------------------------------------------------------- trustee
class Trustee:
    """Models an HSM: holds per-centre shares, refuses to output before T."""

    def __init__(self, idx: int):
        self.idx = idx
        self.sk, self.pk = K.new_signer()
        self._shares: dict[int, bytes] = {}
        self._pair: dict[int, bytes] = {}
        self.release_time = 0
        self.exam_id = b""

    def release_batch(self, now: int) -> dict[int, bytes]:
        if now < self.release_time:
            raise EarlyRelease(f"trustee {self.idx}: refuses before T (now={now} < {self.release_time})")
        out = {}
        for c, share in self._shares.items():
            tag = K.mac(self._pair[c], self.exam_id, c.to_bytes(2, "big"),
                        self.release_time.to_bytes(4, "big"), bytes([self.idx]), share)
            out[c] = bytes([self.idx]) + share + tag
        return out

    def sign_root(self, statement: bytes) -> bytes:
        return K.sign(self.sk, statement)


# ---------------------------------------------------------------- bundle
@dataclass
class Bundle:
    """Pre-positioned (days earlier, any channel incl. courier/USB). Public."""
    centre_id: int
    ct: bytes
    key_commit: bytes
    content_commit: bytes
    proof: list
    root: bytes
    root_sigs: dict
    exam_id: bytes
    release_time: int
    n_centres: int = C.N_CENTRES

    def size(self) -> int:
        return len(self.ct)


@dataclass
class Exam:
    exam_id: bytes
    release_time: int
    trustees: list
    puzzle: K.TimeLockPuzzle
    bundles: dict
    credentials: dict           # centre_id -> CS_c  (provisioned to centres)
    trustee_pks: dict
    authority_record: dict      # private: centre -> {salt, qids}  (escrow for investigations)
    tree: L.MerkleTree
    log: L.AuditLog
    paper_assign: np.ndarray    # centre -> paper index (identity here, kept for clarity)


def run_ceremony(bank: Bank, papers: np.ndarray, release_time: int, puzzle_t: int,
                 puzzle_bits: int = 2048, log: L.AuditLog | None = None) -> Exam:
    n = len(papers)
    exam_id = os.urandom(8)
    log = log or L.AuditLog()
    trustees = [Trustee(i + 1) for i in range(C.N_TRUSTEES)]
    for t in trustees:
        t.release_time, t.exam_id = release_time, exam_id
    U = os.urandom(16)
    puzzle = K.TimeLockPuzzle.create(U, puzzle_t, puzzle_bits)
    creds, bundles, record, leaves = {}, {}, {}, []
    for c in range(n):
        CS, Kc = os.urandom(16), os.urandom(16)
        creds[c] = CS
        shares = K.shamir_split(Kc, C.THRESHOLD, C.N_TRUSTEES)
        for t in trustees:
            t._shares[c] = shares[t.idx]
            t._pair[c] = K.hkdf(CS, info=b"trustee" + bytes([t.idx]), length=16)
        key = K.hkdf(Kc + U + CS, info=b"paperkey" + c.to_bytes(2, "big"), salt=exam_id)
        qids = [int(q) for q in papers[c]]
        body = json.dumps({"exam": exam_id.hex(), "centre": c, "questions": [
            {"qid": q, "topic": C.TOPICS[int(bank.topic[q])], "marks": 1, "text": bank.text[q]} for q in qids]}
        ).encode()
        ct = K.seal(key, body, exam_id + c.to_bytes(2, "big"))
        salt = os.urandom(16)
        cc, kc = L.content_commit(salt, qids), K.key_commitment(key)
        record[c] = {"salt": salt, "qids": qids}
        leaves.append(L.leaf_hash(c, cc, K.H(ct), kc))
        bundles[c] = Bundle(c, ct, kc, cc, [], b"", {}, exam_id, release_time, n)
    tree = L.MerkleTree(leaves)
    stmt = L.root_statement(exam_id, tree.root, release_time, n)
    sigs = {t.idx: t.sign_root(stmt) for t in trustees}
    for c, b in bundles.items():
        b.proof, b.root, b.root_sigs = tree.proof(c), tree.root, sigs
    log.append("ceremony", {"exam": exam_id.hex(), "root": tree.root.hex(), "T": release_time,
                            "n_centres": n, "puzzle_t": puzzle_t})
    # wipe ceremony secrets (best effort in Python; HSM/air-gapped in real life)
    del U
    pks = {t.idx: t.pk for t in trustees}
    return Exam(exam_id, release_time, trustees, puzzle, bundles, creds, pks, record, tree, log,
                np.arange(n))


# ----------------------------------------------------------------- relay
def relay_assemble(exam: Exam, trustee_batches: list[dict], U: bytes, centre_id: int,
                   max_entries: int = C.N_TRUSTEES) -> bytes:
    ents = [b[centre_id] for b in trustee_batches if centre_id in b][:max_entries]
    if len(ents) < C.THRESHOLD:
        raise ReleaseError("fewer than 3 trustee approvals")
    return build_payload(centre_id, exam.release_time, U, ents)


# ---------------------------------------------------------------- centre
class Centre:
    def __init__(self, centre_id: int, credential: bytes, trustee_pks: dict, exam_id: bytes):
        self.id, self._cs, self.pks, self.exam_id = centre_id, credential, trustee_pks, exam_id

    def verify_bundle(self, b: Bundle) -> bool:
        """Offline, before T: bundle really is the one committed under a root signed by >=3 trustees."""
        leaf = L.leaf_hash(self.id, b.content_commit, K.H(b.ct), b.key_commit)
        if not L.verify_proof(leaf, b.proof, b.root):
            return False
        stmt = L.root_statement(b.exam_id, b.root, b.release_time, b.n_centres)
        good = sum(K.verify(self.pks[i], s, stmt) for i, s in b.root_sigs.items() if i in self.pks)
        return good >= C.THRESHOLD

    def open(self, b: Bundle, payload: bytes) -> dict:
        cid, T, U, ents = parse_payload(payload)
        if cid != self.id or T != b.release_time:
            raise ReleaseError("payload not for this centre/exam")
        good = {}
        for e in ents:
            idx, share, tag = e[0], e[1:17], e[17:]
            pair = K.hkdf(self._cs, info=b"trustee" + bytes([idx]), length=16)
            want = K.mac(pair, self.exam_id, self.id.to_bytes(2, "big"), T.to_bytes(4, "big"),
                         bytes([idx]), share)
            if idx in self.pks and K.hmac.compare_digest(tag, want):
                good[idx] = share
        if len(good) < C.THRESHOLD:
            raise ReleaseError(f"only {len(good)} authentic trustee approvals (<{C.THRESHOLD})")
        Kc = K.shamir_combine(dict(list(good.items())[:C.THRESHOLD]))
        key = K.hkdf(Kc + U + self._cs, info=b"paperkey" + self.id.to_bytes(2, "big"), salt=self.exam_id)
        if K.key_commitment(key) != b.key_commit:
            raise ReleaseError("derived key does not match committed key (wrong U / forged payload)")
        try:
            pt = K.unseal(key, b.ct, self.exam_id + self.id.to_bytes(2, "big"))
        except InvalidTag as e:
            raise ReleaseError("authentication failure") from e
        return json.loads(pt)
