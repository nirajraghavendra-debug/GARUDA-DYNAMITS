"""Evidence pack: tie an attribution to a cryptographically fixed assignment, and
a toolkit that plays the adversary against the release protocol."""
from __future__ import annotations
import base64
from . import config as C
from . import crypto as K
from . import ledger as L
from .release import Exam, Bundle, ReleaseError, parse_payload


def verify_assignment(exam: Exam, centre_id: int, published_root: bytes, record: dict | None = None) -> dict:
    """Authority reveals (salt, question ids) for a suspect centre.  We recompute the
    leaf and check it against the root that >=3 trustees signed BEFORE distribution."""
    rec = record or exam.authority_record[centre_id]
    b: Bundle = exam.bundles[centre_id]
    cc = L.content_commit(rec["salt"], rec["qids"])
    leaf = L.leaf_hash(centre_id, cc, K.H(b.ct), b.key_commit)
    proof_ok = L.verify_proof(leaf, exam.tree.proof(centre_id), published_root)
    stmt = L.root_statement(exam.exam_id, published_root, exam.release_time, len(exam.bundles))
    sigs = sum(K.verify(exam.trustee_pks[i], s, stmt) for i, s in b.root_sigs.items())
    return {"centre": centre_id, "assignment_matches_signed_root": proof_ok,
            "trustee_signatures_valid": sigs, "signatures_required": C.THRESHOLD,
            "VERIFIED": bool(proof_ok and sigs >= C.THRESHOLD)}


# --------------------------------------------------------------- adversary
def try_open_without_authority(exam: Exam, centre_id: int, colluding: list[int],
                               know_U: bytes | None = None, know_cs: bytes | None = None) -> tuple[bool, str]:
    """Insiders read trustee HSM memory directly (bypassing the clock check) and try to
    open centre_id's paper early with whatever else they hold."""
    shares = {t.idx: t._shares[centre_id] for t in exam.trustees if t.idx in colluding}
    b = exam.bundles[centre_id]
    if len(shares) < C.THRESHOLD:
        # with fewer than 3 shares Shamir interpolation yields an unrelated value
        Kc = K.shamir_combine(shares)
    else:
        Kc = K.shamir_combine(dict(list(shares.items())[:C.THRESHOLD]))
    U = know_U if know_U is not None else b"\x00" * 16
    CS = know_cs if know_cs is not None else b"\x00" * 16
    key = K.hkdf(Kc + U + CS, info=b"paperkey" + centre_id.to_bytes(2, "big"), salt=exam.exam_id)
    if K.key_commitment(key) == b.key_commit:
        return True, "OPENED"
    missing = []
    if len(shares) < C.THRESHOLD:
        missing.append(f"only {len(shares)} trustee shares")
    if know_U is None:
        missing.append("time-lock value U")
    if know_cs is None:
        missing.append("centre credential")
    return False, "failed: missing " + ", ".join(missing) if missing else "failed"


def flip_bit(payload: bytes, pos: int = 30) -> bytes:
    b = bytearray(payload)
    b[pos] ^= 0x01
    return bytes(b)


def sms_text(payload: bytes) -> str:
    return base64.b64encode(payload).decode()
