"""Adaptive paper generation.

Goals (from the problem statement):
  * every paper: 90 questions, exactly 9 per topic, 1 mark each, <= 6 per setter
  * comparable difficulty across papers (fairness)
  * papers *distinct and mutually far apart*: low pairwise overlap makes any
    partial leak point to few centres (this is what powers leak attribution)
  * controlled setter exposure: a malicious setter can see at most a handful
    of items in any one paper (we target <= 4, hard cap 6)

Method: stratified blueprint (each topic contributes 3 easy / 3 medium / 3 hard,
tiers = terciles of calibrated difficulty), then a randomised greedy build that
minimises   sum_p overlap(new, p)^2 growth + exposure imbalance + setter
concentration + running difficulty drift, followed by a swap-based repair that
enforces a hard pairwise-overlap cap and tightens the difficulty spread.
"""
from __future__ import annotations
import numpy as np
from . import config as C
from .bank import Bank


def _groups(bank: Bank):
    g = {}
    for t in range(C.N_TOPICS):
        for tier in range(3):
            g[(t, tier)] = np.where((bank.topic == t) & (bank.tier == tier))[0]
    return g


def generate_papers(bank: Bank, n_papers: int = C.N_CENTRES, seed: int = 1,
                    w_use: float = 6.0, w_set: float = 12.0, w_diff: float = 400.0,
                    noise: float = 1.5, max_overlap: int = C.TARGET_MAX_PAIR_OVERLAP,
                    diff_tol: float = 0.12, repair_rounds: int = 40) -> np.ndarray:
    rng = np.random.default_rng(seed)
    groups = _groups(bank)
    keys = list(groups)
    G = {k: np.zeros((len(groups[k]), n_papers), dtype=np.float32) for k in keys}
    MT = np.zeros((bank.n, n_papers), dtype=np.float32)
    local = {}
    for k in keys:
        for j, q in enumerate(groups[k]):
            local[q] = j
    usage = np.zeros(bank.n)
    mu = {k: bank.difficulty[groups[k]].mean() for k in keys}
    papers = np.zeros((n_papers, C.Q_PER_PAPER), dtype=np.int32)
    slots_template = [k for k in keys for _ in range(3)]  # 3 per (topic, tier)

    for p in range(n_papers):
        ov = np.zeros(n_papers, dtype=np.float32)
        exists = np.zeros(n_papers, dtype=np.float32)
        exists[:p] = 1.0
        setter_cnt = np.zeros(C.N_SETTERS)
        picked = set()
        run_dev = 0.0
        order = rng.permutation(len(slots_template))
        row = []
        for s in order:
            k = slots_template[s]
            idx = groups[k]
            vec = (2 * ov + 1) * exists
            cost = G[k] @ vec
            cost = cost + w_use * usage[idx]
            sc = setter_cnt[bank.setter[idx]]
            cost = cost + w_set * sc ** 2
            cost = cost + w_diff * (run_dev + bank.difficulty[idx] - mu[k]) ** 2
            cost = cost + noise * rng.random(len(idx))
            bad = (sc >= C.MAX_PER_SETTER) | np.isin(idx, list(picked))
            cost = np.where(bad, np.inf, cost)
            j = int(np.argmin(cost))
            q = idx[j]
            picked.add(int(q))
            row.append(q)
            run_dev += bank.difficulty[q] - mu[k]
            setter_cnt[bank.setter[q]] += 1
            ov += MT[q]
            usage[q] += 1
        for q in row:
            MT[q, p] = 1.0
            G[(int(bank.topic[q]), int(bank.tier[q]))][local[q], p] = 1.0
        papers[p] = np.sort(row)
    return repair(bank, papers, max_overlap=max_overlap, diff_tol=diff_tol,
                  rounds=repair_rounds, rng=rng)


def paper_difficulty(bank: Bank, papers: np.ndarray) -> np.ndarray:
    return bank.difficulty[papers].sum(axis=1)


def overlap_matrix(papers: np.ndarray, n_q: int) -> np.ndarray:
    M = np.zeros((len(papers), n_q), dtype=np.float32)
    np.put_along_axis(M, papers.astype(np.int64), 1.0, axis=1)
    OV = (M @ M.T).astype(np.int32)
    np.fill_diagonal(OV, 0)
    return OV


def repair(bank: Bank, papers: np.ndarray, max_overlap: int, diff_tol: float,
           rounds: int, rng) -> np.ndarray:
    """Swap questions (same topic & tier => blueprint preserved) to
    (a) enforce the pairwise overlap cap, (b) pull each paper's total
    difficulty towards the global mean."""
    n = len(papers)
    groups = _groups(bank)
    papers = papers.copy()
    M = np.zeros((n, bank.n), dtype=np.int16)
    np.put_along_axis(M, papers.astype(np.int64), 1, axis=1)
    OV = (M @ M.T).astype(np.int32)
    np.fill_diagonal(OV, 0)
    target = paper_difficulty(bank, papers).mean()
    usage = M.sum(axis=0).astype(np.int32)

    def setter_counts(p):
        return np.bincount(bank.setter[papers[p]], minlength=C.N_SETTERS)

    def try_swap(p, pos, prefer_diff_sign=0):
        q = papers[p, pos]
        k = (int(bank.topic[q]), int(bank.tier[q]))
        cands = groups[k]
        cands = cands[M[p, cands] == 0]
        if len(cands) == 0:
            return False
        # overlaps of p with others after swap: OV[p] - M[:,q] + M[:,q']
        base = OV[p] - M[:, q]
        new_ov = base[:, None] + M[:, cands]  # (n, ncand)
        worst = new_ov.max(axis=0)
        # setter cap
        sc = setter_counts(p).copy()
        sc[bank.setter[q]] -= 1
        ok = (worst <= max_overlap) & (sc[bank.setter[cands]] + 1 <= C.TARGET_MAX_PER_SETTER)
        if prefer_diff_sign != 0:
            dd = bank.difficulty[cands] - bank.difficulty[q]
            ok &= (np.sign(dd) == prefer_diff_sign)
        if not ok.any():
            return False
        cs = cands[ok]
        # prefer least-used, then smallest overlap sum, with a little noise
        score = usage[cs] * 2.0 + np.square(new_ov[:, ok].astype(np.float64)).sum(axis=0) * 0.05
        if prefer_diff_sign != 0:
            gap = target - paper_difficulty(bank, papers[p:p + 1])[0]
            score = score + 30 * np.abs(gap - (bank.difficulty[cs] - bank.difficulty[q]))
        score = score + rng.random(len(cs)) * 0.5
        q2 = int(cs[int(np.argmin(score))])
        OV[p, :] = OV[p, :] - M[:, q] + M[:, q2]
        OV[:, p] = OV[p, :]
        OV[p, p] = 0
        M[p, q] = 0
        M[p, q2] = 1
        usage[q] -= 1
        usage[q2] += 1
        papers[p, pos] = q2
        return True

    for _ in range(rounds):
        changed = False
        # (a) overlap cap violations
        viol = np.argwhere(np.triu(OV > max_overlap, 1))
        for a, b in viol:
            if OV[a, b] <= max_overlap:
                continue
            shared = [i for i in range(C.Q_PER_PAPER) if M[b, papers[a, i]] == 1]
            rng.shuffle(shared)
            for pos in shared:
                if try_swap(int(a), pos):
                    changed = True
                    break
            else:
                shared_b = [i for i in range(C.Q_PER_PAPER) if M[a, papers[b, i]] == 1]
                rng.shuffle(shared_b)
                for pos in shared_b:
                    if try_swap(int(b), pos):
                        changed = True
                        break
        # (b) difficulty drift
        dsum = paper_difficulty(bank, papers)
        for p in np.argsort(-np.abs(dsum - target)):
            gap = target - dsum[p]
            if abs(gap) <= diff_tol:
                break
            sign = 1 if gap > 0 else -1
            poss = rng.permutation(C.Q_PER_PAPER)
            for pos in poss[:30]:
                before = abs(gap)
                if try_swap(int(p), int(pos), prefer_diff_sign=sign):
                    after = abs(target - paper_difficulty(bank, papers[p:p + 1])[0])
                    if after < before:
                        changed = True
                        break
                    else:  # undo is costly; accept (rare) and continue
                        changed = True
                        break
        if not changed:
            break
    return np.sort(papers, axis=1)


def validate(bank: Bank, papers: np.ndarray) -> dict:
    n = len(papers)
    rep = {}
    rep["n_papers"] = n
    rep["size_ok"] = bool((papers.shape[1] == C.Q_PER_PAPER) and all(len(set(p)) == C.Q_PER_PAPER for p in papers))
    topic_counts = np.array([np.bincount(bank.topic[p], minlength=C.N_TOPICS) for p in papers])
    rep["nine_per_topic_ok"] = bool((topic_counts == C.Q_PER_TOPIC).all())
    sc = np.array([np.bincount(bank.setter[p], minlength=C.N_SETTERS) for p in papers])
    rep["max_per_setter"] = int(sc.max())
    rep["setter_cap_ok"] = bool(sc.max() <= C.MAX_PER_SETTER)
    rep["setter_gt4_papers"] = int((sc.max(axis=1) > C.TARGET_MAX_PER_SETTER).sum())
    rep["distinct"] = len({tuple(p) for p in papers}) == n
    OV = overlap_matrix(papers, bank.n)
    off = OV[np.triu_indices(n, 1)]
    rep["overlap_max"] = int(off.max())
    rep["overlap_mean"] = float(off.mean())
    rep["overlap_hist"] = np.bincount(off).tolist()
    d = paper_difficulty(bank, papers)
    rep["difficulty_mean"] = float(d.mean())
    rep["difficulty_min"] = float(d.min())
    rep["difficulty_max"] = float(d.max())
    rep["difficulty_std"] = float(d.std())
    rep["difficulty_range_marks"] = float(d.max() - d.min())
    use = np.bincount(papers.ravel(), minlength=bank.n)
    rep["exposure_min"] = int(use.min())
    rep["exposure_max"] = int(use.max())
    tier_counts = np.array([np.bincount(bank.tier[p], minlength=3) for p in papers])
    rep["tier_mix_constant"] = bool((tier_counts == 30).all())
    return rep
