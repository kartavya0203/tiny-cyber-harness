import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from scanner import scan_file
from reviewer import review

def main(target):
    """Print findings as JSON. Returns 2 if anything could not be scanned, else 0."""
    if not os.path.exists(target):
        print(f"error: no such file or folder: {target}", file=sys.stderr)
        return 2
    files = [target] if os.path.isfile(target) else [
        os.path.join(r, f) for r, _, fs in os.walk(target) for f in fs if f.endswith(".py")]
    findings, sources = [], {}
    for p in files:
        sources[p] = open(p, encoding="utf-8", errors="ignore").read()
        findings += scan_file(p)
    print(json.dumps(review(findings, sources), indent=2))
    failed = [f["file"] for f in findings if f["vuln_class"] == "scan_error"]
    for path in failed:
        print(f"warning: not fully scanned: {path}", file=sys.stderr)
    return 2 if failed else 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
