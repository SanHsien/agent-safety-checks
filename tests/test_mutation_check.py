"""scripts/mutation_check.py 的單元測試：用迷你 repo 驗證每種結果與結束碼。"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import mutation_check as mc  # noqa: E402

SOURCE = "def adult(age):\n    return age >= 18\n"
STRONG = "assert m.adult(18) and not m.adult(17)"
WEAK = "assert m.adult(30)"


class MutationCheckTest(unittest.TestCase):
    def run_on(self, check: str, **change):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "m.py").write_text(SOURCE, encoding="utf-8")
            (root / "tests" / "test_m.py").write_text(
                "import sys, unittest\nsys.path.insert(0, '.')\nimport m\n"
                f"class T(unittest.TestCase):\n    def test_it(self):\n        {check}\n", encoding="utf-8")
            item = {"file": "m.py", "old": ">= 18", "new": "> 18", "tests": "test_m.py", "why": "邊界", **change}
            listing = root / "list.json"
            listing.write_text(json.dumps([item]), encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = mc.main(["--root", str(root), "--list", str(listing), "--timeout", "30"])
            self.assertEqual((root / "m.py").read_text(encoding="utf-8"), SOURCE)  # 原始碼不得被動到
            return code, out.getvalue()

    def test_caught_and_missed_mutations(self):
        code, out = self.run_on(STRONG)
        self.assertEqual(code, 0, out)
        self.assertIn("[KILLED]", out)
        code, out = self.run_on(WEAK)
        self.assertEqual(code, 1, out)
        self.assertIn("[SURVIVED]", out)

    def test_stale_ambiguous_or_unparsable_entries_are_broken_not_caught(self):
        for change in ({"old": ">= 21"}, {"old": "a"}, {"new": ">= ("}, {"file": "gone.py"}, {"file": "../m.py"}):
            with self.subTest(change=change):
                code, out = self.run_on(STRONG, **change)
                self.assertEqual(code, 1, out)
                self.assertIn("[BROKEN]", out)

    def test_undecidable_cases_return_2(self):
        for check, change in ((" assert False".strip(), {}), (STRONG, {"tests": "test_none.py"}), (STRONG, {"why": ""}),
                              (STRONG, {"new": ">= 18"})):
            with self.subTest(change=change):
                self.assertEqual(self.run_on(check, **change)[0], 2)

    def test_the_real_list_still_matches_the_source(self):
        for item in mc.load(ROOT / "scripts" / "mutations.json"):
            with self.subTest(why=item["why"]):
                mc.mutate((ROOT / item["file"]).read_text(encoding="utf-8"), item)
                self.assertTrue((ROOT / "tests" / item["tests"]).is_file())


if __name__ == "__main__":
    unittest.main()
