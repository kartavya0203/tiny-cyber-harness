import json
import os
import subprocess
import sys
import tempfile
import unittest

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src")
sys.path.insert(0, SRC)
from reviewer import review
from scanner import scan_source


def scan(source):
    return [vars(f) for f in scan_source(source, "app.py")]


def classes(source):
    return [f["vuln_class"] for f in scan(source)]


def run_cli(target):
    return subprocess.run([sys.executable, os.path.join(SRC, "scan.py"), target],
                          capture_output=True, text=True)


class TestIncompleteScans(unittest.TestCase):
    def test_unparseable_files_are_reported(self):
        for source in ("def broken(:\n", "x = 1\0", "x = " + "1+" * 20000 + "1"):
            self.assertIn("scan_error", classes(source))

    def test_scan_error_is_never_dropped(self):
        findings = [vars(f) for f in scan_source("def broken(:\n", "tests/x.py")]
        self.assertEqual(review(findings, {})[0]["verdict"], "keep")

    def test_cli_scans_other_files_and_exits_2(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, text in (("bad.py", "def broken(:\n"), ("evil.py", "eval(x)\n")):
                with open(os.path.join(folder, name), "w") as f:
                    f.write(text)
            result = run_cli(folder)
        self.assertEqual(result.returncode, 2)
        self.assertEqual({f["vuln_class"] for f in json.loads(result.stdout)},
                         {"scan_error", "code_execution"})

    def test_cli_exit_codes_for_clean_and_missing_targets(self):
        with tempfile.TemporaryDirectory() as folder:
            self.assertEqual(run_cli(folder).returncode, 0)
            self.assertEqual(run_cli(os.path.join(folder, "missing")).returncode, 2)


class TestRedaction(unittest.TestCase):
    def test_secret_values_never_reach_evidence(self):
        for source in (
            'password = "hunter2-S3CRET"',
            'password = "abcdefgh\'S3CRET"',
            'password = "first-part" "S3CRET"',
            'cfg = {"api_key": "S3CRET-one", "token": "S3CRET-two"}',
            'eval(f(password="S3CRET-value"))',
            'eval(f(password=b"S3CRET"))',
            "x = 1; " + " " * 90 + 'password = "S3CRET-' + "z" * 80 + '"',
        ):
            findings = scan(source)
            self.assertTrue(findings, source)
            self.assertNotIn("S3CRET", json.dumps(findings), source)


class TestShellQuote(unittest.TestCase):
    def test_only_real_shell_quoting_is_trusted(self):
        call = 'import os\ndef f(x): os.system(f"cat {%s(x)}")\n'
        for imports, name, flagged in (
            ("import shlex", "shlex.quote", False),
            ("from shlex import quote", "quote", False),
            ("from shlex import quote as q", "q", False),
            ("from urllib.parse import quote", "quote", True),
            ("import urllib.parse", "urllib.parse.quote", True),
            ("", "misquote", True),
        ):
            found = "command_injection" in classes(imports + "\n" + call % name)
            self.assertEqual(found, flagged, (imports, name))


class TestPlaceholders(unittest.TestCase):
    def verdict(self, source):
        return review(scan(source), {})[0]["verdict"]

    def test_placeholders_are_dropped(self):
        for value in ("your_api_key_here", "changeme", "change-me", "xxxxxxxx",
                      "insert_key_here", "api_key_placeholder"):
            self.assertEqual(self.verdict(f'API_KEY = "{value}"'), "drop", value)

    def test_real_secrets_near_placeholder_words_are_kept(self):
        for source in ('your_api_key = "q8Zr41LmPw77"',
                       'API_KEY = "q8Zr41LmPw77"  # placeholder',
                       'API_KEY = "q8Zrxxxx41LmPw77"',
                       'c = {"token": "changeme", "password": "q8Zr41LmPw77"}'):
            self.assertEqual(self.verdict(source), "keep", source)


if __name__ == "__main__":
    unittest.main()
