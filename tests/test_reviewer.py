import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from reviewer import is_test_or_example


class TestPathFilter(unittest.TestCase):
    def test_real_code_is_kept(self):
        for path in ("src/latest/app.py", "contest.py", "src/attestation.py",
                     "C:\\code\\latest\\app.py"):
            self.assertFalse(is_test_or_example(path), path)

    def test_test_and_example_files_are_dropped(self):
        for path in ("tests/helpers.py", "src/test_app.py", "app_test.py",
                     "examples/demo.py", "conftest.py", "pkg\\tests\\x.py"):
            self.assertTrue(is_test_or_example(path), path)


if __name__ == "__main__":
    unittest.main()
