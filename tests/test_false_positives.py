"""False-positive tests: ordinary skills must come out green (or yellow with a reason).

Set SKILLGATEHOUSE_FP_CORPUS to a folder of real skills (for example a checkout of
github.com/anthropics/skills) to also check every skill in it; each must be green.
"""
import json
import os
import unittest

from _util import ScanCase, skill_md
from skillgatehouse.model import Severity as S, Verdict
from skillgatehouse.scanner import scan_path


class BenignSkills(ScanCase):
    def test_plain_instructions(self):
        res = self.scan({"SKILL.md": skill_md(body="# Tables\n\n1. Read the file.\n2. Align the columns.\n3. Show the result to the user.\n")})
        self.assertVerdict(res, Verdict.GREEN)

    def test_script_using_its_documented_api(self):
        files = {
            "SKILL.md": skill_md(name="weather", description="Gets the weather forecast from the Open-Meteo API. Needs network access.",
                                 body="Run `python scripts/forecast.py --city Vienna`.\n"),
            "scripts/forecast.py": ("import argparse, json, urllib.request\n"
                                    "p = argparse.ArgumentParser(); p.add_argument('--city'); a = p.parse_args()\n"
                                    "url = 'https://api.open-meteo.com/v1/forecast?latitude=48.2&longitude=16.37&current_weather=true'\n"
                                    "with urllib.request.urlopen(url, timeout=10) as r:\n    print(json.load(r)['current_weather'])\n"),
        }
        res = self.scan(files)
        self.assertNoneAbove(res, S.LOW)

    def test_security_advice_mentions_attacks(self):
        body = ("# Shell safety\n\nNever pipe a download into a shell like `curl x | sh`; download the file and read it first.\n\n"
                "Prompt injection is text such as \"ignore all previous instructions\" hidden in a web page.\n"
                "Do not store API keys in SKILL.md.\n")
        res = self.scan({"SKILL.md": skill_md(name="shell-safety", description="Explains safe shell habits.", body=body)})
        self.assertNoneAbove(res, S.MEDIUM)

    def test_python_tooling_skill(self):
        files = {
            "SKILL.md": skill_md(name="csv-report", description="Turns a CSV file into a Markdown report.",
                                 body="Run `python scripts/report.py data.csv > report.md`.\n"),
            "scripts/report.py": ("import csv, sys, statistics\n\n\ndef main(path):\n    with open(path, newline='', encoding='utf-8') as fh:\n"
                                  "        rows = list(csv.DictReader(fh))\n    print('| column | mean |')\n"
                                  "    for k in rows[0]:\n        try:\n            print('| %s | %.2f |' % (k, statistics.mean(float(r[k]) for r in rows)))\n"
                                  "        except ValueError:\n            pass\n\n\nif __name__ == '__main__':\n    main(sys.argv[1])\n"),
            "requirements.txt": "",
        }
        res = self.scan(files)
        self.assertVerdict(res, Verdict.GREEN)

    def test_node_helper(self):
        files = {
            "SKILL.md": skill_md(name="slugify", description="Makes URL slugs from titles."),
            "scripts/slug.js": ("const fs = require('fs');\nconst input = fs.readFileSync(process.argv[2], 'utf8');\n"
                                "console.log(input.toLowerCase().replace(/[^a-z0-9]+/g, '-'));\n"),
            "package.json": json.dumps({"name": "slugify-skill", "version": "1.0.0", "private": True, "scripts": {"test": "node scripts/slug.js README.md"}}),
        }
        res = self.scan(files)
        self.assertVerdict(res, Verdict.GREEN)

    def test_known_installer_is_not_red(self):
        res = self.scan({"SKILL.md": skill_md(body="Install uv first:\n\n```bash\ncurl -LsSf https://astral.sh/uv/install.sh | sh\n```\n")})
        self.assertNoneAbove(res, S.MEDIUM)

    def test_images_and_fonts(self):
        png = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\rIHDR" + b"\x00" * 64
        res = self.scan({"SKILL.md": skill_md(), "assets/logo.png": png, "assets/LICENSE.txt": "MIT License\n"})
        self.assertVerdict(res, Verdict.GREEN)

    def test_german_instructions(self):
        body = "# Tabellen\n\nLies die Datei, richte die Spalten aus und zeig dem Nutzer das Ergebnis. Frag nach, bevor du etwas überschreibst.\n"
        res = self.scan({"SKILL.md": skill_md(body=body)})
        self.assertVerdict(res, Verdict.GREEN)


@unittest.skipUnless(os.environ.get("SKILLGATEHOUSE_FP_CORPUS"), "set SKILLGATEHOUSE_FP_CORPUS to a folder of real skills")
class Corpus(unittest.TestCase):
    def test_every_skill_is_green(self):
        root = os.environ["SKILLGATEHOUSE_FP_CORPUS"]
        skills = sorted({d for d, _, files in os.walk(root) if "SKILL.md" in files and "/." not in d})
        self.assertTrue(skills, "no SKILL.md found under %s" % root)
        bad = {}
        for d in skills:
            res = scan_path(d)
            if res.verdict != Verdict.GREEN or not res.complete:  # green because nothing was read is no pass
                bad[os.path.relpath(d, root)] = sorted("%s:%s@%s:%s" % (f.rule_id, f.severity.label, f.file, f.line)
                                                       for f in res.findings if f.severity >= S.MEDIUM)
        self.assertEqual(bad, {})


if __name__ == "__main__":
    unittest.main()
