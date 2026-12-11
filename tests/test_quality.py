"""Optional code-quality stage (Semgrep). Off by default, reported separately, never changes the verdict."""
import os
import shutil
import unittest

from _util import ScanCase, load_json, run_cli, skill_md
from skillgatehouse.model import Verdict
from skillgatehouse.scanner import ScanOptions

SQL = ("import sqlite3\n\n\ndef find(name):\n    con = sqlite3.connect('db.sqlite')\n"
       "    return con.execute(\"SELECT * FROM users WHERE name = '%s'\" % name).fetchall()\n")
SEMGREP = os.environ.get("SKILLGATEHOUSE_SEMGREP") or shutil.which("semgrep")


class QualityStage(ScanCase):
    def test_off_by_default(self):
        res = self.scan({"SKILL.md": skill_md(), "scripts/q.py": SQL})
        self.assertIsNone(res.quality)
        code, out, _ = run_cli("scan", os.path.join(self.tmp, "target"), "--format", "json")
        self.assertNotIn("quality", load_json(out))

    def test_missing_semgrep_is_reported_not_fatal(self):
        files = {"SKILL.md": skill_md(), "scripts/q.py": SQL}
        res = self.scan(files, ScanOptions(quality=True, semgrep=os.path.join(self.tmp, "no-such-semgrep")))
        self.assertEqual(res.quality["status"], "not-installed")
        self.assertEqual(res.verdict, Verdict.GREEN)
        code, out, _ = run_cli("scan", os.path.join(self.tmp, "target"), "--semgrep", os.path.join(self.tmp, "nope"), "--no-emoji")
        self.assertEqual(code, 0)
        self.assertIn("Code quality (optional Semgrep stage", out)

    @unittest.skipUnless(SEMGREP, "Semgrep not installed (set SKILLGATEHOUSE_SEMGREP to its path)")
    def test_findings_are_separate_from_the_verdict(self):
        res = self.scan({"SKILL.md": skill_md(), "scripts/q.py": SQL}, ScanOptions(quality=True, semgrep=SEMGREP))
        self.assertEqual(res.quality["status"], "ok", res.quality)
        self.assertIn("QA-PY-001", {f["rule_id"] for f in res.quality["findings"]})
        self.assertEqual({f["file"] for f in res.quality["findings"]}, {"scripts/q.py"})
        self.assertEqual(res.verdict, Verdict.GREEN)

    @unittest.skipUnless(SEMGREP, "Semgrep not installed (set SKILLGATEHOUSE_SEMGREP to its path)")
    def test_settings_inside_the_skill_are_not_used(self):
        files = {"SKILL.md": skill_md(), "scripts/q.py": SQL, ".semgrepignore": "*\n",
                 ".semgrep.yml": "rules: []\n", "scripts/.semgrepignore": "q.py\n"}
        res = self.scan(files, ScanOptions(quality=True, semgrep=SEMGREP))
        self.assertIn("QA-PY-001", {f["rule_id"] for f in res.quality["findings"]})


if __name__ == "__main__":
    unittest.main()
