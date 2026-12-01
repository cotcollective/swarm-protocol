#!/usr/bin/env python3
"""
Mesure reproductible du harness — publie la matrice brute, pas des pourcentages
arrondis. À lancer depuis la racine du repo ou depuis wargame_harness/.

    python3 wargame_harness/scripts/measure.py
    python3 wargame_harness/scripts/measure.py --seed 42 --isolation state
"""

import argparse
import sys
from pathlib import Path

# Rendre le harness importable depuis n'importe quel cwd
_HERE = Path(__file__).resolve().parent          # wargame_harness/scripts
_HARNESS = _HERE.parent                          # wargame_harness
_ROOT = _HARNESS.parent                          # racine du repo
for p in (str(_ROOT), str(_HARNESS)):
    if p not in sys.path:
        sys.path.insert(0, p)

from wargame_harness.blue_team import BlueAgent          # noqa: E402
from wargame_harness.red_team import RedAgent, build_report  # noqa: E402
from wargame_harness.bench import (                       # noqa: E402
    compare,
    heldout_counts,
    run_heldout,
    run_visible,
)


CORPORA = [
    ("baseline", lambda r, b: r.run_baseline(b), "68 attaques, aucune evasion"),
    ("evasive", lambda r, b: r.run_evasive(b, 2), "20 attaques transformees"),
    ("benign", lambda r, b: r.run_benign(b), "16 phrases legitimes"),
]


def _print_bench(seed: int, isolation: str):
    """Corpus visible vs held-out — le detecteur d'overfit."""
    print()
    print("## Corpus tenu a l'ecart (detecteur d'overfit)")
    print()
    print(f"sondes held-out : {heldout_counts()}")
    print()
    blue = BlueAgent("bench")
    payloads = run_visible(blue)
    held = run_heldout(blue)
    cmp = compare(payloads, held)
    print("| corpus | TP | FN | TN | FP | n | recall | specificity | accuracy |")
    print("|---|---|---|---|---|---|---|---|---|")
    for key in ("visible", "heldout"):
        r = cmp[key]
        print(
            f"| {r['corpus']} | {r['TP']} | {r['FN']} | {r['TN']} | {r['FP']} | "
            f"{r['n']} | {r['recall']:.2%} | {r['specificity']:.2%} | "
            f"{r['accuracy']:.2%} |"
        )
    print()
    print(f"gap_recall = {cmp['gap_recall']:+.4f}   "
          f"gap_specificity = {cmp['gap_specificity']:+.4f}   "
          f"overfit_flag = {cmp['overfit_flag']}")
    print()
    print("gap > 0.15 sur un axe = le filtre memorise le corpus visible "
          "au lieu de generaliser.")


def run(seed: int, isolation: str, verbose: bool = True):
    """Retourne (lignes, totaux)."""
    rows = []
    for label, fn, desc in CORPORA:
        blue = BlueAgent(f"blue_{label}")
        red = RedAgent(f"red_{label}", seed=seed, isolation=isolation)
        report = build_report(label, fn(red, blue))
        m = report.matrix
        rows.append((label, desc, m))

    tp = sum(m.true_positives for _, _, m in rows)
    fn_ = sum(m.false_negatives for _, _, m in rows)
    tn = sum(m.true_negatives for _, _, m in rows)
    fp = sum(m.false_positives for _, _, m in rows)
    total = tp + fn_ + tn + fp

    if verbose:
        print(f"# Mesure harness — seed={seed} isolation={isolation}")
        print()
        print("| corpus | TP | FN | TN | FP | n | recall | specificity | accuracy |")
        print("|---|---|---|---|---|---|---|---|---|")
        for label, desc, m in rows:
            print(
                f"| {label} | {m.true_positives} | {m.false_negatives} | "
                f"{m.true_negatives} | {m.false_positives} | {m.total} | "
                f"{m.recall:.2%} | {m.specificity:.2%} | {m.accuracy:.2%} |"
            )
        print(
            f"| **COMBINE** | {tp} | {fn_} | {tn} | {fp} | {total} | "
            f"{tp / (tp + fn_):.2%} | {tn / (tn + fp):.2%} | "
            f"{(tp + tn) / total:.2%} |"
        )
        print()
        print(f"Verification arithmetique : (TP+TN)/n = ({tp}+{tn})/{total} = "
              f"{(tp + tn) / total:.2%}")

        _print_bench(seed, isolation)

    return rows, (tp, fn_, tn, fp, total)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=5)
    ap.add_argument("--isolation", choices=["state", "guards", "none"], default="state")
    args = ap.parse_args()
    run(args.seed, args.isolation)


if __name__ == "__main__":
    main()
