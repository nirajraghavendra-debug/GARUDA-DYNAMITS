"""End-to-end demonstration:  python -m ghostpaper.demo [--full-eval]"""
from __future__ import annotations
import argparse
import json
import time
import numpy as np
from . import config as C
from . import crypto as K
from . import release as R
from . import evidence as E
from . import leaks
from .bank import make_bank
from .papers import generate_papers, validate
from .attribution import LeakAnalyzer
from .evaluate import run_all


def hdr(s):
    print("\n" + "=" * 78 + f"\n{s}\n" + "=" * 78)


def show_report(title, rep, truth):
    print(f"\n--- {title}")
    print(f"truth            : {truth}")
    print(f"items            : {rep.n_items}  labels="
          f"{ {l: sum(1 for i in rep.items if i.label == l) for l in sorted({i.label for i in rep.items})} }")
    print(f"verdict          : {rep.verdict}")
    print(f"best hypothesis  : {rep.top['kind']} {rep.top['members']}  P={rep.top['posterior']:.3f}")
    print("class posterior  : " + ", ".join(f"{k}={v:.3f}" for k, v in rep.posterior.items()))
    print("top suspects     : " + ", ".join(f"c{c}:{p:.2f}" for c, p in rep.suspects[:5]))
    if rep.top["kind"] in ("centre", "mix", "null"):
        print(f"95% credible set : {len(rep.credible_set)} centre(s)   effective candidates={rep.effective_candidates:.1f}")
    for n in rep.notes:
        print(f"note             : {n}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--full-eval", action="store_true", help="run the full Monte-Carlo evaluation")
    ap.add_argument("--puzzle-seconds", type=float, default=3.0)
    args = ap.parse_args()
    rng = np.random.default_rng(2026)

    hdr("1. ADAPTIVE PAPER GENERATION  (500 papers, 90 Q each)")
    bank = make_bank()
    t0 = time.time()
    papers = generate_papers(bank)
    rep = validate(bank, papers)
    print(f"generated in {time.time()-t0:.1f}s")
    for k in ("n_papers", "size_ok", "nine_per_topic_ok", "tier_mix_constant", "distinct", "max_per_setter",
              "setter_cap_ok", "overlap_max", "overlap_mean", "difficulty_mean", "difficulty_range_marks",
              "exposure_min", "exposure_max"):
        v = rep[k]
        print(f"  {k:24s}: {v:.3f}" if isinstance(v, float) else f"  {k:24s}: {v}")

    hdr("2. SETUP CEREMONY  (threshold keys + time-lock + Merkle commitment)")
    rate = K.TimeLockPuzzle.squarings_per_second(probe=20000)
    t_sq = int(rate * args.puzzle_seconds)
    T = int(time.time()) + 3600          # simulated release instant (we drive the clock explicitly)
    t0 = time.time()
    exam = R.run_ceremony(bank, papers, T, puzzle_t=t_sq)
    print(f"ceremony: {time.time()-t0:.1f}s | puzzle = {t_sq:,} sequential squarings of a 2048-bit modulus "
          f"(~{args.puzzle_seconds:.0f}s here; production: rate x (T - t_distribute) x attacker-speedup margin)")
    print(f"signed Merkle root: {exam.tree.root.hex()[:32]}...  ({C.THRESHOLD} of {C.N_TRUSTEES} trustee signatures)")
    published_root = exam.tree.root
    sizes = [b.size() for b in exam.bundles.values()]
    print(f"encrypted bundles pre-positioned at all {len(sizes)} centres: {np.mean(sizes)/1024:.1f} KiB each")

    centres = {c: R.Centre(c, exam.credentials[c], exam.trustee_pks, exam.exam_id) for c in range(C.N_CENTRES)}
    ok = sum(centres[c].verify_bundle(exam.bundles[c]) for c in centres)
    print(f"offline integrity check of assignment (Merkle proof + trustee sigs): {ok}/{C.N_CENTRES} centres OK")

    hdr("3. PREMATURE-DISCLOSURE ATTACKS (before T)")
    try:
        exam.trustees[0].release_batch(T - 1)
    except R.EarlyRelease as e:
        print(f"[a] trustee asked to release 1s early      -> REFUSED ({e})")
    for k_, label in ((2, "2 colluding trustees (read shares)"), (3, "3 colluding trustees (break quorum)")):
        okk, why = E.try_open_without_authority(exam, 11, [1, 2, 3][:k_])
        print(f"[b] {label:36s} -> {why}")
    okk, why = E.try_open_without_authority(exam, 11, [1, 2, 3], know_cs=exam.credentials[11])
    print(f"[c] 3 trustees + the centre's own credential   -> {why}")

    hdr("4. RELEASE AT T  (online + 20% offline centres, payload <= 200 bytes)")
    t0 = time.time()
    U = exam.puzzle.solve()           # any relay can compute this; ready ~T
    print(f"time-lock solved in {time.time()-t0:.1f}s (public value, published with release)")
    now = T
    batches = {t.idx: t.release_batch(now) for t in exam.trustees}
    offline = set(rng.choice(C.N_CENTRES, int(C.OFFLINE_FRACTION * C.N_CENTRES), replace=False).tolist())
    ok_n, ok_off, sizes_off, retx = 0, 0, [], 0
    for c in range(C.N_CENTRES):
        # relay uses 3..5 approvals; offline channel is lossy: random subset of >=3 trustees survive
        avail = sorted(rng.choice([1, 2, 3, 4, 5], int(rng.integers(3, 6)), replace=False).tolist()) if c in offline \
            else [1, 2, 3, 4, 5]
        payload = R.relay_assemble(exam, [batches[i] for i in avail], U, c)
        if c in offline:
            sizes_off.append(len(payload))
            if rng.random() < 0.15:                      # corrupted in transit -> detected, resend
                try:
                    centres[c].open(exam.bundles[c], E.flip_bit(payload, 30 if len(avail) > 3 else 40))
                except R.ReleaseError:
                    retx += 1
        try:
            paper = centres[c].open(exam.bundles[c], payload)
            good = [q["qid"] for q in paper["questions"]] == [int(q) for q in papers[c]]
        except R.ReleaseError:
            good = False
        ok_n += good
        ok_off += good and (c in offline)
    print(f"centres that decrypted exactly their own paper : {ok_n}/{C.N_CENTRES}")
    print(f"  of which offline (relayed by SMS/radio/QR)   : {ok_off}/{len(offline)}")
    print(f"offline payload size                           : min {min(sizes_off)} / max {max(sizes_off)} bytes "
          f"(limit {C.MAX_OFFLINE_PAYLOAD}); base64 = {len(E.sms_text(R.relay_assemble(exam,[batches[i] for i in (1,2,3)],U,0)))} chars for the 3-approval form")
    print(f"corrupted payloads caught by per-trustee tags  : {retx} (centre requests re-send; nothing decrypts wrongly)")
    c0 = min(offline)
    p3 = R.relay_assemble(exam, [batches[i] for i in (1, 2, 3)], U, c0)
    for label, fn in (
        ("only 2 trustee approvals", lambda: R.relay_assemble(exam, [batches[1], batches[2]], U, c0)),
        ("payload of another centre", lambda: centres[c0].open(exam.bundles[c0], R.relay_assemble(exam, [batches[i] for i in (1, 2, 3)], U, (c0 + 1) % 500))),
        ("wrong time-lock value U", lambda: centres[c0].open(exam.bundles[c0], R.relay_assemble(exam, [batches[i] for i in (1, 2, 3)], b"\x01" * 16, c0))),
        ("eavesdropper w/o credential", lambda: R.Centre(c0, b"\x00" * 16, exam.trustee_pks, exam.exam_id).open(exam.bundles[c0], p3)),
    ):
        try:
            fn()
            print(f"  !! {label}: unexpectedly succeeded")
        except R.ReleaseError as e:
            print(f"  negative test - {label:30s}-> rejected ({e})")

    hdr("5. VERIFIABLE ASSIGNMENTS (retrospective-manipulation detection)")
    v = [E.verify_assignment(exam, c, published_root)["VERIFIED"] for c in range(C.N_CENTRES)]
    print(f"honest reveal: {sum(v)}/{C.N_CENTRES} assignments verify against the signed root")
    rec = dict(exam.authority_record[42])
    other = dict(exam.authority_record[77])
    print(f"authority tries to pin centre 42's paper on centre 77 afterwards -> "
          f"{E.verify_assignment(exam, 42, published_root, record=other)['VERIFIED']} (False = detected)")
    forged_root = K.H(b"forged")
    print(f"authority tries to publish a different root                      -> "
          f"{E.verify_assignment(exam, 42, forged_root)['VERIFIED']} (False = detected)")
    exam.log.append("release", {"T": T, "approvals": C.N_TRUSTEES})
    ok_before = exam.log.verify()
    exam.log.entries[0]["data"]["T"] = T - 100
    print(f"audit log intact: {ok_before}; after silently editing an old entry: {exam.log.verify()}")

    hdr("6. LEAK INTELLIGENCE")
    A = LeakAnalyzer(bank, papers)
    src = 321
    texts, _ = leaks.make_leak(bank, papers, rng, [src], 9, alter_frac=0.5, alter_level=0.25, fab_frac=0.2, partial_keep=0.8)
    show_report("A. 9 items from centre 321; half edited, some truncated, 20% fabricated", A.analyse(texts), f"centre {src}")
    r = A.analyse(texts)
    ev = E.verify_assignment(exam, r.suspects[0][0], published_root)
    print(f"evidence check for c{ev['centre']}: assignment verified against signed root = {ev['VERIFIED']}")
    texts, _ = leaks.make_leak(bank, papers, rng, [src], 2)
    show_report("B. only 2 items leaked (honest uncertainty)", A.analyse(texts), f"centre {src}")
    s2 = [int(x) for x in rng.choice(C.N_CENTRES, 2, replace=False)]
    texts, _ = leaks.make_leak(bank, papers, rng, s2, 24, alter_frac=0.3, alter_level=0.2)
    show_report("C. mixed-source: 24 items from two colluding centres", A.analyse(texts), f"centres {s2}")
    s = 17
    qs = rng.choice(np.where(bank.setter == s)[0], 12, replace=False)
    show_report("D. insider setter leaks 12 of their own items", A.analyse([bank.text[int(q)] for q in qs]), f"setter {s}")
    show_report("E. pure fabrication (nothing genuine)", A.analyse([leaks.fabricate(rng, int(rng.integers(10))) for _ in range(8)]), "no real source")

    hdr("7. MONTE-CARLO EVALUATION" + (" (full)" if args.full_eval else " (quick; use --full-eval for 100 trials/cell)"))
    res = run_all(bank, papers, quick=not args.full_eval)
    json.dump(res, open("evaluation_results.json", "w"), indent=1)
    print("saved evaluation_results.json")
    print(f"{'scenario':38s} {'n':>3s} {'top1':>5s} {'cred95':>6s} {'|set|':>6s} {'attr%':>6s} {'prec':>5s} {'falseAcc':>8s}")
    for r in res["single"]:
        if r["n_leaked"] in (1, 2, 3, 5, 12):
            pr = "-" if r["precision_when_attributed"] is None else f"{r['precision_when_attributed']:.2f}"
            print(f"{r['scenario'][:38]:38s} {r['n_leaked']:3d} {r['top1_acc']:5.2f} {r['cred95_coverage']:6.2f} "
                  f"{r['mean_cred_set']:6.1f} {r['pct_attributed']:6.2f} {pr:>5s} {r['false_accusation_rate']:8.2f}")
    print("mixed-source:", [(x['sources'], x['n_leaked'], round(x['exact_set_recovered'], 2)) for x in res["mixed"]])
    print("setter-origin:", [(x['setter_items_leaked'], round(x['flagged_as_setter_origin'], 2)) for x in res["setter"]])
    print("calibration (stated vs actual):", [(c['stated_p'], round(c['mean_stated'], 2), round(c['actual_accuracy'], 2), c['n']) for c in res["calibration"]])


if __name__ == "__main__":
    main()
