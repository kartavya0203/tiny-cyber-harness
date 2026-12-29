# Tiny Cyber Harness

A small, eval-driven vulnerability scanner for Python code. It uses only the
standard library, never executes the code it scans, and makes no network calls.

This is a learning project, not a replacement for Bandit or Semgrep. The focus
is on measuring a scanner honestly: the evaluation set includes tricky safe code
and cases the scanner is known to get wrong.

## How it works

1. **Scanner** (`src/scanner.py`): mostly AST-based checks for 9 vulnerability classes:
   `hardcoded_secret`, `sql_injection`, `unsafe_deserialization`,
   `command_injection`, `weak_hash`, `code_execution`, `insecure_randomness`,
   `path_traversal` and `ssrf`. Most rules ask whether *dynamic* data reaches a
   dangerous call, so parameterized SQL, `subprocess` argument lists and
   fixed-host URLs are not flagged.
2. **Reviewer** (`src/reviewer.py`): a second pass that marks placeholder secrets
   and test/example files as `drop`. It is rule-based. An LLM reviewer (Mistral)
   is only a stub: no API call is made.
3. **Evaluation** (`eval/run_eval.py`): precision, recall and F1 on 22 labelled
   files (13 vulnerable, 9 clean).

## Usage

Requires Python 3.9 or later. There is nothing to install.

```bash
python src/scan.py samples/                # scan a folder, output JSON
python src/scan.py samples/vuln_ssrf.py    # scan one file
python eval/run_eval.py                    # run the evaluation
python -m unittest discover tests          # run the unit tests
```

Each finding has a file, line, class, evidence snippet, confidence, verdict and reason.
Detected secret values are shown as `<redacted>`. A file that cannot be fully scanned
is reported as `scan_error`, and `scan.py` then exits with code 2.

## Results

Counted per (file, vulnerability class), so this measures whether a class was
caught in a file, not whether every instance was.

```
class                         TP  FP  FN   prec   rec    F1
code_execution                 2   0   0   1.00  1.00  1.00
command_injection              3   0   0   1.00  1.00  1.00
hardcoded_secret               4   0   0   1.00  1.00  1.00
insecure_randomness            3   0   1   1.00  0.75  0.86
path_traversal                 2   1   0   0.67  1.00  0.80
sql_injection                  3   1   1   0.75  0.75  0.75
ssrf                           3   0   0   1.00  1.00  1.00
unsafe_deserialization         2   0   0   1.00  1.00  1.00
weak_hash                      3   0   0   1.00  1.00  1.00

Precision 0.93  Recall 0.93  F1 0.93  (TP=25 FP=2 FN=2)
```

**These numbers do not predict real-world accuracy.** The samples are small and
were written alongside the rules. All four errors come from two files kept in
the set because the scanner gets them wrong:

- `samples/vuln_hard_missed.py`: missed issues that need cross-function tracking.
- `samples/clean_hard_whitelist.py`: safe values from fixed allowlists that still
  look dynamic, so they are flagged.

## Known limitations

- Module aliases are missed, such as `import subprocess as sp`.
- URLs passed by keyword (`requests.get(url=u)`) or through a `requests.Session`
  are missed.
- Data is not tracked between functions, and variable names are shared across a
  file, so an unsafe `query` in one function can cause a false positive in another.
- Some safety checks are loose: any use of `basename` or `hostname` in a function
  silences the path traversal or SSRF rule there. For SSRF, so does any use of
  `ALLOWED` or `ALLOWED_HOSTS`.
- Fixed URL names are remembered for the whole file, so a risky URL variable that
  reuses the name of a constant is missed.
- A line that mentions `os.environ` or `getenv` is never flagged as a hardcoded secret.
- Redaction covers values next to names like `password` or `api_key`. Other sensitive
  text on a flagged line can still appear in the output.

## Roadmap

- Fix the limitations above and add each one to the evaluation set
- Connect a real LLM reviewer and compare results before and after
- Compare against Bandit and Semgrep, and test on code written by others

## About the samples

Files in `samples/` are deliberately vulnerable. Do not run or reuse them. Every
secret in them is fake.
