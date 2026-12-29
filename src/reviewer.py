"""Reviewer: second pass that cuts obvious false positives.

Today this is deterministic heuristics only (placeholder secrets, test /
example files). The Mistral API reviewer is a stub: if MISTRAL_API_KEY is
set we count the call we *would* make, but no network call happens yet.
That keeps the eval offline and reproducible; wiring a real Mistral chat
call per finding (file context in, keep/drop + reason out) is the next
step, and the eval exists to measure whether it actually helps.
"""
import os
import re

PLACEHOLDER_MARKERS = ("changeme", "xxxx", "your_", "placeholder", "insert_")
TEST_DIRS = {"test", "tests", "example", "examples"}
TEST_FILE_RE = re.compile(r"(test|example)(_.*)?\.py|.*_(test|example)\.py|conftest\.py")


def is_test_or_example(path: str) -> bool:
    """Match whole path parts, so latest/app.py and contest.py are still reviewed."""
    *dirs, name = re.split(r"[\\/]", path.lower())
    return bool(TEST_DIRS & set(dirs) or TEST_FILE_RE.fullmatch(name))


def review(findings: list[dict], sources: dict[str, str]) -> list[dict]:
    key = os.environ.get("MISTRAL_API_KEY")
    reviewed, calls = [], 0
    for f in findings:
        verdict, reason = "keep", "heuristic: sink reachable in file"
        if is_test_or_example(f["file"]):
            verdict, reason = "drop", "test/example file"
        if f["vuln_class"] == "hardcoded_secret" and any(
                x in f["evidence"].lower() for x in PLACEHOLDER_MARKERS):
            verdict, reason = "drop", "placeholder secret"
        if key:
            calls += 1  # stub: one Mistral chat call per finding, not yet wired
            reason += " (Mistral reviewer stub: call counted, not sent)"
        reviewed.append({**f, "verdict": verdict, "reason": reason})
    return reviewed
