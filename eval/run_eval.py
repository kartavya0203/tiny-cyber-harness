"""Labelled eval: precision / recall / F1 overall and per vuln class.

Counting unit is (file, vuln_class): a class present in a file counts once
whether the scanner reports one finding or five. That keeps the labels
simple and auditable, at the cost of not measuring per-instance recall --
stated here and in the README so the numbers are not oversold.

Two files are deliberately hard and are expected to cost points:
- samples/vuln_hard_missed.py    (false negatives: needs cross-function taint)
- samples/clean_hard_whitelist.py (false positives: needs whitelist reasoning)
"""
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from scanner import scan_file
from reviewer import review

base = os.path.join(os.path.dirname(__file__), "..", "samples")
with open(os.path.join(os.path.dirname(__file__), "labels.json")) as f:
    labels = json.load(f)

per_class = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0})
errors = []
for fname in sorted(labels):
    expected = set(labels[fname])
    path = os.path.join(base, fname)
    with open(path) as f:
        sources = {path: f.read()}
    # Review by sample name, so the folder the repo is cloned into cannot affect results.
    findings = [{**x, "file": fname} for x in scan_file(path)]
    kept = [x for x in review(findings, sources) if x["verdict"] == "keep"]
    found = {x["vuln_class"] for x in kept}
    for cls in found & expected:
        per_class[cls]["tp"] += 1
    for cls in found - expected:
        per_class[cls]["fp"] += 1
        errors.append(f"FP {fname}: {cls}")
    for cls in expected - found:
        per_class[cls]["fn"] += 1
        errors.append(f"FN {fname}: {cls}")
    print(f"{fname:32s} expected {sorted(expected)}")
    print(f"{'':32s} found    {sorted(found)}")


def scores(tp, fp, fn):
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return precision, recall, f1


print(f"\n{len(labels)} labelled sample files, "
      f"{sum(len(v) for v in labels.values())} labelled (file, class) pairs")
print(f"\n{'class':28s} {'TP':>3s} {'FP':>3s} {'FN':>3s}  {'prec':>5s} {'rec':>5s} {'F1':>5s}")
tp = fp = fn = 0
for cls in sorted(per_class):
    c = per_class[cls]
    tp += c["tp"]; fp += c["fp"]; fn += c["fn"]
    p, r, f1 = scores(c["tp"], c["fp"], c["fn"])
    print(f"{cls:28s} {c['tp']:3d} {c['fp']:3d} {c['fn']:3d}  {p:5.2f} {r:5.2f} {f1:5.2f}")

p, r, f1 = scores(tp, fp, fn)
print(f"\nPrecision {p:.2f}  Recall {r:.2f}  F1 {f1:.2f}  (TP={tp} FP={fp} FN={fn})")
if errors:
    print("\nErrors (kept in the set on purpose -- see module docstring):")
    for e in errors:
        print(" ", e)
