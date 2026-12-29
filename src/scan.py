import json, os, sys
sys.path.insert(0, os.path.dirname(__file__))
from scanner import scan_file
from reviewer import review

def main(target):
    files = [target] if os.path.isfile(target) else [
        os.path.join(r, f) for r, _, fs in os.walk(target) for f in fs if f.endswith(".py")]
    findings, sources = [], {}
    for p in files:
        sources[p] = open(p, encoding="utf-8", errors="ignore").read()
        findings += scan_file(p)
    print(json.dumps(review(findings, sources), indent=2))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
