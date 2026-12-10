"""Synthetic leak generators used to stress-test attribution
(exact, altered, partial, fabricated, mixed-source)."""
from __future__ import annotations
import numpy as np
from .bank import Bank, _make_text
from . import config as C

_FILL = ["system", "value", "unit", "case", "model", "state", "input", "limit", "rate", "step"]


def alter(text: str, rng, level: float) -> str:
    """Replace a fraction `level` of tokens (numbers perturbed, words swapped)."""
    w = text.split()
    k = max(1, int(round(level * len(w))))
    for i in rng.choice(len(w), size=min(k, len(w)), replace=False):
        tok = w[i]
        digits = "".join(ch for ch in tok if ch.isdigit())
        if digits and rng.random() < 0.7:
            w[i] = tok.replace(digits, str(int(digits) + int(rng.integers(1, 9))), 1)
        else:
            w[i] = _FILL[int(rng.integers(len(_FILL)))]
    return " ".join(w)


def truncate(text: str, rng, keep: float) -> str:
    w = text.split()
    n = max(4, int(len(w) * keep))
    start = int(rng.integers(0, max(1, len(w) - n + 1)))
    return " ".join(w[start:start + n])


def fabricate(rng, topic: int) -> str:
    return _make_text(rng, topic, int(rng.integers(10_000, 99_999)))


def make_leak(bank: Bank, papers: np.ndarray, rng, sources, n_items: int, *,
              alter_frac: float = 0.0, alter_level: float = 0.25,
              fab_frac: float = 0.0, partial_keep: float = 1.0,
              decoy_frac: float = 0.0, shares=None):
    """Draw n_items from the source papers (split by `shares`) then degrade them."""
    sources = list(sources)
    shares = shares or [1 / len(sources)] * len(sources)
    texts, truth_q = [], []
    used = set()
    for _ in range(n_items):
        s = sources[int(rng.choice(len(sources), p=shares))]
        pool = [q for q in papers[s] if q not in used] or list(papers[s])
        q = int(rng.choice(pool))
        if rng.random() < decoy_frac:          # genuine question, but NOT from the leaker's paper
            while True:
                q2 = int(rng.integers(bank.n))
                if q2 not in set(int(x) for x in papers[s]):
                    q = q2
                    break
        used.add(q)
        t = bank.text[q]
        if rng.random() < fab_frac:
            t = fabricate(rng, int(bank.topic[q]))
        else:
            if rng.random() < alter_frac:
                t = alter(t, rng, alter_level)
            if partial_keep < 1.0:
                t = truncate(t, rng, partial_keep)
        texts.append(t)
        truth_q.append(q)
    return texts, truth_q
