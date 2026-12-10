
import os, math, random, hashlib, json, difflib, re
from itertools import combinations
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

N_CENTRES, N_TOPICS, N_SETTERS, PER_SETTER = 500, 10, 40, 75
PER_TOPIC, MAX_PER_SETTER, ABILITIES = 9, 6, (-1, 0, 1)
PRIME = 2**521 - 1

def make_bank(seed=1):
    r = random.Random(seed); bank = []
    for s in range(N_SETTERS):
        for i in range(PER_SETTER):
            qid = s * PER_SETTER + i
            bank.append({"id": qid, "setter": s, "topic": qid % N_TOPICS,
                         "b": round(r.uniform(-2, 2), 3), "text": f"Q{qid} placeholder question text"})
    return bank

def p_correct(a, b): return 1 / (1 + math.exp(-(a - b)))
def score_vec(paper, bank): return [sum(p_correct(a, bank[q]["b"]) for q in paper) for a in ABILITIES]

def gen_paper(bank, by_topic, r, targets, tries=3):
    best, best_err = None, 1e9
    for _ in range(tries):
        paper, cnt, ok = [], {}, True
        for t in range(N_TOPICS):
            pool = by_topic[t][:]; r.shuffle(pool); got = 0
            for q in pool:
                s = bank[q]["setter"]
                if cnt.get(s, 0) < MAX_PER_SETTER:
                    paper.append(q); cnt[s] = cnt.get(s, 0) + 1; got += 1
                    if got == PER_TOPIC: break
            if got < PER_TOPIC: ok = False; break
        if not ok: continue
        vec = score_vec(paper, bank)
        err = max(abs(x - y) for x, y in zip(vec, targets))
        for _ in range(6000):
            if err < 0.12: break
            i = r.randrange(len(paper)); old = paper[i]
            new = r.choice(by_topic[bank[old]["topic"]])
            if new in paper: continue
            so, sn = bank[old]["setter"], bank[new]["setter"]
            if sn != so and cnt.get(sn, 0) >= MAX_PER_SETTER: continue
            nv = [v - p_correct(a, bank[old]["b"]) + p_correct(a, bank[new]["b"]) for v, a in zip(vec, ABILITIES)]
            ne = max(abs(x - y) for x, y in zip(nv, targets))
            if sum((x-y)**2 for x,y in zip(nv,targets)) <= sum((x-y)**2 for x,y in zip(vec,targets)):
                cnt[so] -= 1; cnt[sn] = cnt.get(sn, 0) + 1
                paper[i], vec, err = new, nv, ne
        if err < best_err: best, best_err = paper[:], err
        if err < 0.1: break
    return best

def generate_papers(bank, n=N_CENTRES, seed=7):
    r = random.Random(seed)
    by_topic = {t: [q["id"] for q in bank if q["topic"] == t] for t in range(N_TOPICS)}
    targets = [PER_TOPIC * N_TOPICS * sum(p_correct(a, q['b']) for q in bank) / len(bank) for a in ABILITIES]
    papers, seen = [], set()
    while len(papers) < n:
        p = gen_paper(bank, by_topic, r, targets)
        key = tuple(sorted(p))
        if key in seen: continue
        seen.add(key); papers.append(sorted(p))
    return papers

def check_fairness(papers, bank):
    vecs = [score_vec(p, bank) for p in papers]
    return [round(max(v[i] for v in vecs) - min(v[i] for v in vecs), 3) for i in range(3)]

def h(b): return hashlib.sha256(b).hexdigest()

def merkle_root(leaves):
    lvl = [bytes.fromhex(x) for x in leaves]
    while len(lvl) > 1:
        if len(lvl) % 2: lvl.append(lvl[-1])
        lvl = [hashlib.sha256(lvl[i] + lvl[i+1]).digest() for i in range(0, len(lvl), 2)]
    return lvl[0].hex()

def commit_assignments(papers):
    leaves = [h(json.dumps({"centre": c, "paper": p}).encode()) for c, p in enumerate(papers)]
    return merkle_root(leaves), leaves

def shamir_split(secret_int, k=3, n=5):
    coeffs = [secret_int] + [random.SystemRandom().randrange(PRIME) for _ in range(k - 1)]
    return [(x, sum(c * pow(x, i, PRIME) for i, c in enumerate(coeffs)) % PRIME) for x in range(1, n + 1)]

def shamir_combine(shares):
    s = 0
    for j, (xj, yj) in enumerate(shares):
        num = den = 1
        for m, (xm, _) in enumerate(shares):
            if m != j: num = num * -xm % PRIME; den = den * (xj - xm) % PRIME
        s = (s + yj * num * pow(den, -1, PRIME)) % PRIME
    return s

class ReleaseSystem:
    def __init__(self, papers, release_time):
        self.T = release_time
        self.master = int.from_bytes(os.urandom(32), "big")
        self.shares = shamir_split(self.master)
        self.creds = {c: os.urandom(16) for c in range(len(papers))}
        self.papers, self.approvals, self.blobs = papers, {}, {}
        for c, p in enumerate(papers):
            k = self._key(self.master, c)
            nonce = os.urandom(12)
            self.blobs[c] = nonce + AESGCM(k).encrypt(nonce, json.dumps(p).encode(), str(c).encode())

    def _key(self, master, c):
        return hashlib.sha256(master.to_bytes(66, "big") + c.to_bytes(2, "big")).digest()

    def trustee_approve(self, tid, now, server_time_ok):
        if now < self.T or not server_time_ok: return False
        self.approvals[tid] = self.shares[tid - 1]; return True

    def release_online(self, c, cred, now):
        if now < self.T or self.creds[c] != cred or len(self.approvals) < 3: return None
        m = shamir_combine(list(self.approvals.values())[:3])
        k = self._key(m, c); b = self.blobs[c]
        return json.loads(AESGCM(k).decrypt(b[:12], b[12:], str(c).encode()))

    def sms_payload(self, c, now):
        if now < self.T or len(self.approvals) < 3: return None
        m = shamir_combine(list(self.approvals.values())[:3])
        wk = hashlib.sha256(self.creds[c] + b"sms").digest(); nonce = os.urandom(12)
        return nonce + AESGCM(wk).encrypt(nonce, self._key(m, c), str(c).encode())

    @staticmethod
    def offline_open(cred, c, payload, blob):
        wk = hashlib.sha256(cred + b"sms").digest()
        k = AESGCM(wk).decrypt(payload[:12], payload[12:], str(c).encode())
        return json.loads(AESGCM(k).decrypt(blob[:12], blob[12:], str(c).encode()))

def norm(t): return re.sub(r"\W+", " ", t.lower()).strip()

def match_question(text, bank, thr=0.8):
    t = norm(text); best, bs = None, 0
    for q in bank:
        s = difflib.SequenceMatcher(None, t, norm(q["text"])).ratio()
        if s > bs: best, bs = q["id"], s
    return best if bs >= thr else None

def attribute_leak(leaked_texts, bank, papers):
    matched = [m for m in (match_question(t, bank) for t in leaked_texts) if m is not None]
    n_dec = len(leaked_texts) - len(matched); ms = set(matched)
    paper_scores = sorted(((len(ms & set(p)) / max(len(ms), 1), c) for c, p in enumerate(papers)), reverse=True)[:5]
    setter_cnt = {}
    for q in matched: setter_cnt[bank[q]["setter"]] = setter_cnt.get(bank[q]["setter"], 0) + 1
    top = paper_scores[0][0] if paper_scores else 0
    second = paper_scores[1][0] if len(paper_scores) > 1 else 0
    verdict = "single-paper" if top > 0.9 else "mixed-source" if top > 0.3 else "setter-memory-or-fabricated"
    return {"matched": len(matched), "unmatched_decoys": n_dec,
            "top_papers": [(c, round(s, 2)) for s, c in paper_scores],
            "setters": sorted(setter_cnt.items(), key=lambda x: -x[1])[:5],
            "verdict": verdict, "confidence": round(max(0, top - second), 2),
            "note": "low confidence if top paper scores are close"}

if __name__ == "__main__":
    bank = make_bank(); papers = generate_papers(bank, 50)
    print("spread", check_fairness(papers, bank))
    root, _ = commit_assignments(papers); print("root", root[:16])
    rs = ReleaseSystem(papers, release_time=100)
    print(rs.release_online(0, rs.creds[0], 50))
    for t in (1, 2, 3): rs.trustee_approve(t, 101, True)
    assert rs.release_online(0, rs.creds[0], 101) == papers[0]
    pl = rs.sms_payload(1, 101); print("sms bytes", len(pl))
    assert ReleaseSystem.offline_open(rs.creds[1], 1, pl, rs.blobs[1]) == papers[1]
    leak = [bank[q]["text"] for q in papers[3][:40]]
    print(attribute_leak(leak, bank, papers))
