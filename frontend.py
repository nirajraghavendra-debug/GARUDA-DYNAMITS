import os
import json
import time
import struct
import hashlib
import secrets
import numpy as np
from dataclasses import dataclass, field
from typing import List, Dict, Tuple, Set
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

# ==============================================================================
# 1. DATA GENERATION (3,000 Questions, 10 Topics, 40 Setters, 500 Centers)
# ==============================================================================

NUM_CENTERS = 500
NUM_QUESTIONS = 3000
NUM_TOPICS = 10
NUM_SETTERS = 40
ITEMS_PER_SETTER = 75
QUESTIONS_PER_PAPER = 90
QUESTIONS_PER_TOPIC = 9
MAX_PER_SETTER = 6

@dataclass
class Question:
    qid: int
    topic: int
    setter: int
    difficulty: float  # 0.0 to 1.0
    text: str

def generate_question_bank() -> List[Question]:
    rng = np.random.default_rng(42)
    questions = []
    # Assign 75 items to each of 40 setters, balanced across 10 topics
    for qid in range(NUM_QUESTIONS):
        setter = qid // ITEMS_PER_SETTER
        topic = (qid % ITEMS_PER_SETTER) % NUM_TOPICS
        difficulty = float(np.round(rng.uniform(0.2, 0.9), 2))
        text = f"Q{qid:04d} [T{topic}|S{setter}|D{difficulty}]: Analyze system invariant {secrets.token_hex(4)} under constraint {qid % 17}."
        questions.append(Question(qid, topic, setter, difficulty, text))
    return questions

# ==============================================================================
# 2. ADAPTIVE PAPER GENERATION (Balanced Difficulty + Setter Cap + Low Overlap)
# ==============================================================================

def generate_500_papers(questions: List[Question]) -> Dict[int, List[int]]:
    """
    Generates 500 distinct, difficulty-balanced 90-question papers.
    Enforces: 9 per topic, <= 6 per setter, tight difficulty band, minimal overlap.
    """
    rng = np.random.default_rng(101)
    by_topic: Dict[int, List[Question]] = {t: [] for t in range(NUM_TOPICS)}
    for q in questions:
        by_topic[q.topic].append(q)

    target_difficulty = 90 * 0.55  # Target sum ~ 49.5
    tolerance = 1.5
    usage_counts = np.zeros(NUM_QUESTIONS, dtype=int)
    papers: Dict[int, List[int]] = {}

    for cid in range(NUM_CENTERS):
        while True:
            selected: List[Question] = []
            setter_counts = np.zeros(NUM_SETTERS, dtype=int)
            valid = True

            # Sample 9 questions per topic inversely weighted by usage_counts
            for t in range(NUM_TOPICS):
                pool = [q for q in by_topic[t] if setter_counts[q.setter] < MAX_PER_SETTER]
                if len(pool) < QUESTIONS_PER_TOPIC:
                    valid = False
                    break
                weights = 1.0 / (1.0 + usage_counts[[q.qid for q in pool]] ** 2)
                weights /= weights.sum()
                chosen_idx = rng.choice(len(pool), size=QUESTIONS_PER_TOPIC, replace=False, p=weights)
                for idx in chosen_idx:
                    q = pool[idx]
                    selected.append(q)
                    setter_counts[q.setter] += 1

            if not valid or np.any(setter_counts > MAX_PER_SETTER):
                continue

            total_diff = sum(q.difficulty for q in selected)
            if abs(total_diff - target_difficulty) <= tolerance:
                qids = sorted([q.qid for q in selected])
                papers[cid] = qids
                for qid in qids:
                    usage_counts[qid] += 1
                break

    return papers

# ==============================================================================
# 3. VERIFIABLE ASSIGNMENTS (Merkle Tree Commitment)
# ==============================================================================

class MerkleTree:
    def __init__(self, leaves: List[bytes]):
        self.leaves = [hashlib.sha256(leaf).digest() for leaf in leaves]
        self.levels = [self.leaves]
        current = self.leaves
        while len(current) > 1:
            if len(current) % 2 == 1:
                current = current + [current[-1]]
            next_level = [
                hashlib.sha256(current[i] + current[i + 1]).digest()
                for i in range(0, len(current), 2)
            ]
            self.levels.append(next_level)
            current = next_level

    @property
    def root(self) -> bytes:
        return self.levels[-1][0]

    def get_proof(self, index: int) -> List[Tuple[bytes, str]]:
        proof = []
        idx = index
        for level in self.levels[:-1]:
            if len(level) % 2 == 1:
                level = level + [level[-1]]
            if idx % 2 == 0:
                proof.append((level[idx + 1], "R"))
            else:
                proof.append((level[idx - 1], "L"))
            idx //= 2
        return proof

    @staticmethod
    def verify_proof(leaf_data: bytes, proof: List[Tuple[bytes, str]], root: bytes) -> bool:
        curr = hashlib.sha256(leaf_data).digest()
        for sibling, direction in proof:
            if direction == "R":
                curr = hashlib.sha256(curr + sibling).digest()
            else:
                curr = hashlib.sha256(sibling + curr).digest()
        return curr == root

# ==============================================================================
# 4. THRESHOLD CRYPTOGRAPHY (3-of-5 Shamir) & <= 200-BYTE OFFLINE PAYLOAD
# ==============================================================================

PRIME = 2**256 - 189  # 256-bit prime for finite field arithmetic

def split_secret_3_of_5(secret_bytes: bytes) -> List[Tuple[int, int]]:
    secret_int = int.from_bytes(secret_bytes, "big")
    # Degree-2 polynomial for threshold k=3: f(x) = s + a1*x + a2*x^2 mod PRIME
    a1 = secrets.randbelow(PRIME)
    a2 = secrets.randbelow(PRIME)
    shares = []
    for x in range(1, 6):
        y = (secret_int + a1 * x + a2 * (x ** 2)) % PRIME
        shares.append((x, y))
    return shares

def reconstruct_secret_3_of_5(shares: List[Tuple[int, int]]) -> bytes:
    assert len(shares) >= 3, "At least 3 trustee approvals required"
    subset = shares[:3]
    secret = 0
    for i, (xi, yi) in enumerate(subset):
        num, den = 1, 1
        for j, (xj, _) in enumerate(subset):
            if i != j:
                num = (num * (-xj)) % PRIME
                den = (den * (xi - xj)) % PRIME
        lagrange = (yi * num * pow(den, -1, PRIME)) % PRIME
        secret = (secret + lagrange) % PRIME
    return secret.to_bytes(32, "big")

def derive_center_key(master_secret: bytes, center_id: int, center_cred_secret: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=f"GHOST-PAPER-CENTER-{center_id}".encode(),
        info=center_cred_secret,
    )
    return hkdf.derive(master_secret)

def build_offline_release_payload(
    master_secret: bytes,
    release_timestamp: int,
    exam_epoch: int,
    authority_priv_key: ed25519.Ed25519PrivateKey
) -> bytes:
    """
    Constructs a self-verifying offline unlock packet:
    - Magic Header: 4 bytes ("GHST")
    - Exam Epoch: 4 bytes (uint32)
    - Release Timestamp: 8 bytes (uint64)
    - Master Release Secret: 32 bytes
    - Ed25519 Signature over above 48 bytes: 64 bytes
    TOTAL = 112 bytes (Strictly <= 200 bytes limit!)
    """
    body = struct.pack(">4sIQ32s", b"GHST", exam_epoch, release_timestamp, master_secret)
    signature = authority_priv_key.sign(body)
    payload = body + signature
    assert len(payload) <= 200, f"Payload too large: {len(payload)} bytes"
    return payload

def offline_center_unlock(
    payload: bytes,
    encrypted_bundle: bytes,
    nonce: bytes,
    center_id: int,
    center_cred_secret: bytes,
    current_center_time: int,
    authority_pub_key: ed25519.Ed25519PublicKey
) -> str:
    body, signature = payload[:48], payload[48:]
    authority_pub_key.verify(signature, body)  # Raises InvalidSignature if tampered

    magic, epoch, release_ts, master_secret = struct.unpack(">4sIQ32s", body)
    assert magic == b"GHST", "Invalid payload magic"
    assert current_center_time >= release_ts, "Time-bound lock: Premature access denied!"

    center_key = derive_center_key(master_secret, center_id, center_cred_secret)
    aesgcm = AESGCM(center_key)
    plaintext = aesgcm.decrypt(nonce, encrypted_bundle, associated_data=f"CID:{center_id}".encode())
    return plaintext.decode("utf-8")

# ==============================================================================
# 5. INTELLIGENT LEAK ATTRIBUTION (Partial, Altered, Setter, & Mixed Leaks)
# ==============================================================================

def attribute_leak(
    leaked_qids: List[int],
    papers: Dict[int, List[int]],
    questions: List[Question],
    noise_rate: float = 0.02
) -> Dict:
    """
    Performs Bayesian attribution across all 500 centers AND 40 setters,
    detecting single-center leaks, setter insider leaks, mixed-source collusion,
    and reporting calibrated uncertainty.
    """
    leaked_set = set(leaked_qids)
    n_leaked = len(leaked_set)
    if n_leaked == 0:
        return {"status": "INSUFFICIENT_DATA", "message": "No valid questions matched."}

    # 1. Check Insider Setter Hypothesis (Did 1 setter leak their own bank?)
    setter_hits = {}
    for s in range(NUM_SETTERS):
        s_items = set(range(s * ITEMS_PER_SETTER, (s + 1) * ITEMS_PER_SETTER))
        overlap = len(leaked_set & s_items)
        if overlap > 0:
            setter_hits[s] = overlap

    top_setter, top_setter_hits = max(setter_hits.items(), key=lambda x: x[1])

    # 2. Bayesian Log-Likelihood over 500 Centers
    # P(q in leak | Center c leaked) = (1 - noise_rate) if q in P_c else noise_rate * (90/3000)
    p_in = 1.0 - noise_rate
    p_out = noise_rate * (QUESTIONS_PER_PAPER / NUM_QUESTIONS)

