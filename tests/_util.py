"""Shared helpers for the test suite.

Every fixture is written to a fresh temporary folder at test time. The patterns
are harmless text that only *looks* like an attack: nothing here is executed,
downloaded or imported, and no real malware is used.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from skillgatehouse.model import Severity, Verdict  # noqa: E402
from skillgatehouse.scanner import ScanOptions, scan_path  # noqa: E402,F401


def write_tree(root, files):
    """files: relative path -> str | bytes. Creates folders as needed."""
    for rel, content in files.items():
        p = os.path.join(root, *rel.split("/"))
        os.makedirs(os.path.dirname(p), exist_ok=True)
        mode = "wb" if isinstance(content, bytes) else "w"
        kw = {} if isinstance(content, bytes) else {"encoding": "utf-8", "newline": ""}
        with open(p, mode, **kw) as fh:
            fh.write(content)
    return root


SKILL_HEAD = "---\nname: %s\ndescription: %s\n---\n\n"


def skill_md(name="demo-skill", description="Formats Markdown tables. Use when the user asks to tidy a table.", body="# Demo\n\nTidy tables.\n"):
    return SKILL_HEAD % (name, description) + body


class ScanCase(unittest.TestCase):
    """Base class: builds a fixture tree, scans it, offers assertion helpers."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sgh-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def scan(self, files, options=None, sub="target"):
        root = os.path.join(self.tmp, sub)
        os.makedirs(root, exist_ok=True)
        write_tree(root, files)
        return scan_path(root, options or ScanOptions())

    @staticmethod
    def ids(res, min_sev=Severity.INFO):
        return {f.rule_id for f in res.findings if f.severity >= min_sev}

    def assertRule(self, res, rule_id, min_sev=Severity.INFO, file=None):
        hits = [f for f in res.findings if f.rule_id == rule_id and f.severity >= min_sev and (file is None or f.file == file)]
        if not hits:
            got = sorted("%s:%s@%s" % (f.rule_id, f.severity.label, f.file) for f in res.findings)
            self.fail("expected %s (>= %s%s), got: %s" % (rule_id, min_sev.label, " in " + file if file else "", got))
        return hits

    def assertRulePrefix(self, res, prefix, min_sev=Severity.INFO):
        hits = [f for f in res.findings if f.rule_id.startswith(prefix) and f.severity >= min_sev]
        if not hits:
            got = sorted("%s:%s@%s" % (f.rule_id, f.severity.label, f.file) for f in res.findings)
            self.fail("expected a %s* finding (>= %s), got: %s" % (prefix, min_sev.label, got))
        return hits

    def assertVerdict(self, res, verdict):
        if res.verdict != verdict:
            got = sorted("%s:%s@%s:%s" % (f.rule_id, f.severity.label, f.file, f.line) for f in res.findings if f.severity >= Severity.MEDIUM)
            self.fail("verdict %s, expected %s; findings >= medium: %s" % (res.verdict.label, verdict.label, got))

    def assertNoneAbove(self, res, sev):
        bad = [f for f in res.findings if f.severity > sev]
        if bad:
            self.fail("unexpected findings above %s: %s" % (sev.label, sorted("%s:%s@%s:%s %s" % (f.rule_id, f.severity.label, f.file, f.line, f.title) for f in bad)))


def make_symlink(case, src, dst):
    """os.symlink, or skip the test where the user may not create links: Windows without Developer Mode or admin
    rights refuses with WinError 1314. Every other error still fails the test."""
    try:
        os.symlink(src, dst, target_is_directory=os.path.isdir(src))
    except OSError as e:
        if getattr(e, "winerror", None) == 1314:
            case.skipTest("creating symbolic links needs Developer Mode or admin rights on Windows (WinError 1314)")
        raise


def home_env(home):
    """Environment that moves the home folder for a CLI run. Windows takes it from USERPROFILE, not HOME."""
    return {"HOME": home, "USERPROFILE": home}


def run_cli(*argv, env=None):
    """Run the CLI in-process; returns (exit_code, stdout, stderr)."""
    from skillgatehouse import cli
    out, err = io.StringIO(), io.StringIO()
    old_env = None
    if env:
        old_env = {k: os.environ.get(k) for k in env}
        os.environ.update(env)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as e:  # argparse
                code = e.code if isinstance(e.code, int) else 2
    finally:
        if old_env:
            for k, v in old_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
    return code, out.getvalue(), err.getvalue()


def load_json(text):
    return json.loads(text)
