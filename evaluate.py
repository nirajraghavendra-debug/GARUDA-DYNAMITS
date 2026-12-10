"""Monte-Carlo evaluation of the attribution engine (accuracy AND calibration)."""
from __future__ import annotations
import json
import numpy as np
from .bank import Bank
from .attribution import LeakAnalyzer
from . import leaks, config as C


def _single_trial(A: LeakAnalyzer, bank, papers, rng, n, **kw):
    src = int(rng.integers(len(papers)))
    texts, _ = leaks.make_leak(bank, papers, rng, [src], n, **kw)
    rep = A.analyse(texts)
    guess = rep.suspects[0][0] if rep.suspects else -1
    return {
        "top1": guess == src,
        "in_cred": src in rep.credible_set,
        "cred_size": len(rep.credible_set),
        "verdict": rep.verdict,
        "p_top": rep.top["posterior"] if rep.top["kind"] == "centre" else 0.0,
        "correct_top_hyp": rep.top["kind"] == "centre" and rep.top["members"] == [src],
        # innocents named with >=90% marginal probability in a high-confidence verdict
        "false_accusation": rep.verdict.startswith("ATTRIBUTED")
                            and any(c != src and p >= 0.9 for c, p in rep.suspects),
    }


def run_single(A, bank, papers, n_trials=100, seed=0):
    scen = {
        "exact": dict(),
        "altered(50% items, 25% words)": dict(alter_frac=0.5, alter_level=0.25),
        "partial text(50%)+altered": dict(partial_keep=0.5, alter_frac=0.3, alter_level=0.2),
        "30% fabricated": dict(fab_frac=0.3),
        "30% decoys (real Qs of other papers)": dict(decoy_frac=0.3),
    }
    rows = []
    rng = np.random.default_rng(seed)
    for name, kw in scen.items():
        for n in (1, 2, 3, 5, 8, 12, 20, 45):
            res = [_single_trial(A, bank, papers, rng, n, **kw) for _ in range(n_trials)]
            att = [r for r in res if r["verdict"].startswith("ATTRIBUTED")]
            rows.append({
                "scenario": name, "n_leaked": n,
                "top1_acc": float(np.mean([r["top1"] for r in res])),
                "cred95_coverage": float(np.mean([r["in_cred"] for r in res])),
                "mean_cred_set": float(np.mean([r["cred_size"] for r in res])),
                "pct_attributed": len(att) / len(res),
                "precision_when_attributed": (float(np.mean([r["correct_top_hyp"] for r in att])) if att else None),
                "false_accusation_rate": float(np.mean([r["false_accusation"] for r in res])),
                "pct_inconclusive": float(np.mean([r["verdict"] == "INCONCLUSIVE" for r in res])),
            })
    return rows


def run_mixed(A, bank, papers, n_trials=60, seed=1):
    rng = np.random.default_rng(seed)
    rows = []
    for k, n in ((2, 16), (2, 30), (3, 30), (3, 45)):
        full, part, ks = [], [], []
        for _ in range(n_trials):
            src = [int(x) for x in rng.choice(len(papers), k, replace=False)]
            texts, _ = leaks.make_leak(bank, papers, rng, src, n, alter_frac=0.3, alter_level=0.2)
            rep = A.analyse(texts)
            found = {c for c, p in rep.suspects if p > 0.5}
            full.append(set(src) == found)
            part.append(len(set(src) & found) / k)
            ks.append(len(rep.top["members"]) if rep.top["kind"] == "mix" else 1)
        rows.append({"sources": k, "n_leaked": n, "exact_set_recovered": float(np.mean(full)),
                     "mean_fraction_of_sources_found": float(np.mean(part)),
                     "mean_inferred_k": float(np.mean(ks))})
    return rows


def run_setter(A, bank, papers, n_trials=60, seed=2):
    rng = np.random.default_rng(seed)
    rows = []
    for n in (8, 12, 20):
        ok = []
        for _ in range(n_trials):
            s = int(rng.integers(C.N_SETTERS))
            qs = rng.choice(np.where(bank.setter == s)[0], n, replace=False)
            rep = A.analyse([bank.text[int(q)] for q in qs])
            ok.append(rep.posterior["setter"] > 0.5)
        rows.append({"setter_items_leaked": n, "flagged_as_setter_origin": float(np.mean(ok))})
    return rows


def calibration(A, bank, papers, n_trials=600, seed=3):
    """Reliability of the stated posterior: bin P(top single-centre hypothesis) vs actual accuracy."""
    rng = np.random.default_rng(seed)
    pts = []
    for _ in range(n_trials):
        n = int(rng.choice([1, 2, 2, 3, 3, 4, 5, 6, 8, 10]))
        kw = [dict(), dict(alter_frac=0.5, alter_level=0.25), dict(fab_frac=0.3), dict(decoy_frac=0.3)][int(rng.integers(4))]
        src = int(rng.integers(len(papers)))
        texts, _ = leaks.make_leak(bank, papers, rng, [src], n, **kw)
        rep = A.analyse(texts)
        if rep.top["kind"] == "centre":
            pts.append((rep.top["posterior"], rep.top["members"] == [src]))
    pts = np.array(pts, dtype=float)
    bins = [0, 0.2, 0.4, 0.6, 0.8, 0.9, 0.99, 1.0001]
    out = []
    for lo, hi in zip(bins[:-1], bins[1:]):
        m = (pts[:, 0] >= lo) & (pts[:, 0] < hi)
        if m.sum():
            out.append({"stated_p": f"{lo:.2f}-{min(hi,1):.2f}", "n": int(m.sum()),
                        "mean_stated": float(pts[m, 0].mean()), "actual_accuracy": float(pts[m, 1].mean())})
    return out


def run_all(bank: Bank, papers: np.ndarray, quick: bool = False) -> dict:
    A = LeakAnalyzer(bank, papers)
    nt = 30 if quick else 100
    return {
        "single": run_single(A, bank, papers, nt),
        "mixed": run_mixed(A, bank, papers, 20 if quick else 60),
        "setter": run_setter(A, bank, papers, 20 if quick else 60),
        "calibration": calibration(A, bank, papers, 200 if quick else 600),
    }


if __name__ == "__main__":
    from .bank import make_bank
    from .papers import generate_papers
    b = make_bank()
    P = generate_papers(b)
    print(json.dumps(run_all(b, P, quick=True), indent=1))
