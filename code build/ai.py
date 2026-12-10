
import os, json, time, hashlib, random, math
import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import IsolationForest
from ghost_paper_backend import make_bank, generate_papers, merkle_root, h

WORDS = "alpha beta gamma delta sigma kernel vector matrix signal cipher packet router tensor lambda quantum photon entropy neuron socket thread".split()

def fake_texts(bank, seed=3):
    r = random.Random(seed)
    for q in bank:
        q["text"] = " ".join(r.choice(WORDS) + str(r.randint(0, 999)) for _ in range(14))
    return bank

class LeakDetective:
    def __init__(self, bank, papers):
        self.bank, self.papers = bank, papers
        self.vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), sublinear_tf=True)
        self.M = self.vec.fit_transform([q["text"] for q in bank])
        self.pm = np.zeros((len(papers), len(bank)), dtype=bool)
        for c, p in enumerate(papers): self.pm[c, p] = True
        self.setter_of = np.array([q["setter"] for q in bank])

    def match(self, leaked, thr=0.55):
        S = (self.vec.transform(leaked) @ self.M.T).toarray()
        idx, sim = S.argmax(1), S.max(1)
        ok = sim >= thr
        return idx[ok], sim[ok], int((~ok).sum())

    def analyse(self, leaked, top=3):
        ids,unmatched = self.match(leaked)
        n = len(leaked)
        if len(ids) == 0:
            return {"verdict": "fabricated", "confidence": 0.9, "matched": 0, "unmatched": unmatched}
        ids = np.unique(ids)
        cover = self.pm[:, ids].sum(1) / len(ids)
        eps = 0.05
        ll = len(ids) * np.log(np.where(cover > 0, cover, eps)) 
        ll = ll - ll.max(); post = np.exp(ll); post /= post.sum()
        order = np.argsort(-post)[:top]
        ent = float(-(post * np.log(post + 1e-12)).sum() / math.log(len(post)))
        best = cover[order[0]]
        top3 = np.argsort(-cover)[:3]
        union = self.pm[top3][:, ids].any(0).mean()
        sc = np.bincount(self.setter_of[ids], minlength=40)
        setter_conc = sc.max() / len(ids)
        matched_frac = len(ids) / n
        if best >= 0.9: verdict = "single-paper leak"
        elif union >= 0.9: verdict = "mixed leak (up to 3 papers)"
        elif matched_frac >= 0.7 and setter_conc > 0.25: verdict = "setter memory suspected"
        else: verdict = "fabricated or insufficient evidence"
        conf = float(np.clip((1 - ent) * min(1.0, matched_frac + 0.2), 0, 1))
        return {"verdict": verdict, "matched": int(len(ids)), "unmatched_or_decoy": unmatched,
                "candidate_centres": [(int(c), round(float(post[c]), 3), round(float(cover[c]), 2)) for c in order],
                "mixed_cover_top3": [int(c) for c in top3], "top_setter": (int(sc.argmax()), round(float(setter_conc), 2)),
                "uncertainty": round(ent, 3), "confidence": round(conf, 3)}

class AuditLog:
    def __init__(self): self.entries, self.prev = [], "0" * 64
    def add(self, kind, data):
        e = {"t": time.time(), "kind": kind, "data": data, "prev": self.prev}
        self.prev = h(json.dumps(e, sort_keys=True).encode()); e["hash"] = self.prev
        self.entries.append(e); return self.prev
    def verify(self):
        prev = "0" * 64
        for e in self.entries:
            body = {k: e[k] for k in ("t", "kind", "data", "prev")}
            if e["prev"] != prev or h(json.dumps(body, sort_keys=True).encode()) != e["hash"]: return False
            prev = e["hash"]
        return True

class SecureBackup:
    def __init__(self, log):
        self.key, self.snaps, self.log = AESGCM.generate_key(256), [], log
    def snapshot(self, state: dict, label="auto"):
        raw = json.dumps(state, sort_keys=True).encode(); digest = h(raw)
        nonce = os.urandom(12); blob = nonce + AESGCM(self.key).encrypt(nonce, raw, digest.encode())
        self.snaps.append({"label": label, "digest": digest, "blob": blob})
        self.log.add("backup", {"label": label, "digest": digest}); return digest
    def restore(self, idx=-1):
        s = self.snaps[idx]
        try: raw = AESGCM(self.key).decrypt(s["blob"][:12], s["blob"][12:], s["digest"].encode())
        except Exception: self.log.add("restore_failed", {"idx": idx}); return None
        if h(raw) != s["digest"]: return None
        self.log.add("restore", {"idx": idx}); return json.loads(raw)
    def restore_latest_valid(self):
        for i in range(len(self.snaps) - 1, -1, -1):
            st = self.restore(i)
            if st is not None: return i, st
        return None, None

FEATS = ["req_per_min", "failed_auth", "hour_offhours", "distinct_centres", "before_T", "bytes_out", "dup_creds"]

def synth_events(n, attack=False, seed=0):
    r = np.random.default_rng(seed)
    if not attack:
        return np.c_[r.poisson(5, n), r.poisson(0.3, n), r.binomial(1, 0.05, n), r.poisson(1.2, n),
                     np.zeros(n), r.normal(2000, 400, n).clip(0), np.zeros(n)]
    return np.c_[r.poisson(60, n), r.poisson(8, n), r.binomial(1, 0.7, n), r.poisson(15, n),
                 r.binomial(1, 0.6, n), r.normal(30000, 8000, n).clip(0), r.binomial(1, 0.4, n)]

class AIMonitor:
    def __init__(self, backup, log, state_fn):
        self.model = IsolationForest(n_estimators=200, contamination=0.02, random_state=0)
        self.backup, self.log, self.state_fn, self.locked = backup, log, state_fn, False
    def fit(self, normal): self.model.fit(normal)
    def score(self, ev):
        ev = np.atleast_2d(ev)
        return -self.model.score_samples(ev), self.model.predict(ev) == -1
    def handle(self, ev, source="unknown"):
        s, flag = self.score(ev); ev = np.atleast_2d(ev)[0]
        hard = ev[4] == 1 or ev[1] >= 5
        if flag[0] or hard:
            level = "CRITICAL" if hard and flag[0] else "WARN"
            self.log.add("alert", {"src": source, "level": level, "score": round(float(s[0]), 3), "ev": ev.tolist()})
            if level == "CRITICAL":
                self.locked = True
                self.backup.snapshot(self.state_fn(), "pre-incident")
                self.log.add("lockdown", {"src": source})
            return level
        return "OK"

if __name__ == "__main__":
    bank = fake_texts(make_bank()); papers = generate_papers(bank, 100)
    det = LeakDetective(bank, papers)
    r = random.Random(1)
    def edit(t): 
        w = t.split(); 
        for i in r.sample(range(len(w)), 1): w[i] = "xyz"
        return " ".join(w)
    leak = [edit(bank[q]["text"]) for q in papers[7][:50]] + ["totally fake decoy words here %d" % i for i in range(10)]
    print("single", det.analyse(leak))
    mix = [bank[q]["text"] for q in papers[2][:20] + papers[9][:20] + papers[40][:20]]
    print("mixed", det.analyse(mix))
    print("fab", det.analyse(["nothing like it %d" % i for i in range(30)]))
    log = AuditLog(); bk = SecureBackup(log)
    state = {"merkle": merkle_root([h(str(p).encode()) for p in papers]), "n": len(papers)}
    bk.snapshot(state, "initial")
    mon = AIMonitor(bk, log, lambda: state); mon.fit(synth_events(2000))
    print("normal", [mon.handle(e) for e in synth_events(5, seed=5)])
    print("attack", [mon.handle(e, "10.0.0.9") for e in synth_events(5, True, 6)], "locked", mon.locked)
    bk.snaps[-1]["blob"] = bk.snaps[-1]["blob"][:-1] + b"\x00"
    print("restore", bk.restore_latest_valid()[0], "log ok", log.verify())
