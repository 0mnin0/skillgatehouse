"""Repository checks: unpinned workflows, Rust build scripts and git dependencies, and the overview of what the
software can do (never part of the traffic light). Harmless fixtures only."""
import json

from _util import ScanCase, run_cli, skill_md
from skillgatehouse.model import Severity as S, Verdict

README = "# Tool\n\nA desktop application.\n"
RELEASE = ("name: release\non:\n  push:\n    tags: ['v*']\npermissions:\n  contents: write\njobs:\n"
           "  contributors:\n    permissions:\n      contents: read\n    uses: example-org/common/.github/workflows/contributors.yml@main\n"
           "  release:\n    uses: example-org/common/.github/workflows/release.yml@main\n    with:\n      name: tool\n"
           "    secrets:\n      SIGNING_KEY: ${{ secrets.SIGNING_KEY }}\n")


class Workflows(ScanCase):
    def stg(self, res):
        return [f for f in res.findings if f.rule_id == "STG-013"]

    def test_unpinned_reusable_workflow_with_secrets_is_medium_once_per_file(self):
        hits = self.stg(self.scan({"README.md": README, ".github/workflows/release.yml": RELEASE}))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].severity, S.MEDIUM)
        self.assertIn("release.yml@main", hits[0].message)
        self.assertIn("contributors.yml@main", hits[0].message)

    def test_unpinned_without_secrets_or_write_is_a_note(self):
        wf = "on: [push]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: example-org/lint-action@v2\n"
        hits = self.stg(self.scan({"README.md": README, ".github/workflows/lint.yml": wf}))
        self.assertEqual([h.severity for h in hits], [S.INFO])

    def test_github_maintained_actions_are_at_most_low(self):
        wf = ("on: [push]\npermissions:\n  contents: write\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
              "      - uses: actions/checkout@v4\n")
        self.assertEqual([h.severity for h in self.stg(self.scan({".github/workflows/b.yml": wf}))], [S.LOW])

    def test_pinned_is_quiet(self):
        wf = ("on: [push]\njobs:\n  release:\n    uses: example-org/common/.github/workflows/release.yml@" + "a" * 40 +
              "\n    secrets: inherit\n  local:\n    uses: ./.github/workflows/local.yml\n")
        self.assertEqual(self.stg(self.scan({".github/workflows/r.yml": wf})), [])


class RustBuild(ScanCase):
    def test_build_script_kinds(self):
        files = {"Cargo.toml": "[package]\nname = 'a'\n",
                 "build.rs": 'fn main() { let body = reqwest::blocking::get("https://example.invalid/x").unwrap(); }\n',
                 "crates/b/Cargo.toml": "[package]\nname = 'b'\n",
                 "crates/b/build.rs": 'fn main() { std::process::Command::new("sh").arg("-c").arg("echo hi").status().unwrap(); }\n',
                 "crates/c/Cargo.toml": "[package]\nname = 'c'\nbuild = 'tools/gen.rs'\n",
                 "crates/c/tools/gen.rs": 'fn main() { println!("cargo:rerun-if-changed=x"); }\n',
                 "crates/d/Cargo.toml": "[package]\nname = 'd'\n",
                 "crates/d/src/data/build.rs": "fn main() {}\n"}
        res = self.scan(files)
        got = {f.file: f.severity for f in res.findings if f.rule_id == "STG-014"}
        self.assertEqual(got, {"build.rs": S.HIGH, "crates/b/build.rs": S.MEDIUM, "crates/c/tools/gen.rs": S.INFO})

    def test_git_dependencies(self):
        toml = ("[package]\nname = 'app'\n\n[dependencies]\n"
                "craft-update = { git = \"https://github.com/example-org/libs\", rev = \"" + "b" * 40 + "\", features = ['ui'] }\n"
                "moving = { git = \"https://github.com/example-org/moving\", branch = \"main\" }\n\n"
                "[dependencies.tabled]\ngit = \"https://github.com/example-org/tabled\"\n")
        res = self.scan({"README.md": README, "Cargo.toml": toml})
        got = sorted((f.severity.label, f.title) for f in res.findings if f.rule_id == "STG-015")
        self.assertEqual([g[0] for g in got], ["info", "low", "low"])
        self.assertIn("self-update", res.abilities)
        self.assertIn("craft-update", res.abilities["self-update"][0][2])
        self.assertEqual(len(res.abilities["git-dependency"]), 3)

    def test_proc_macro(self):
        res = self.scan({"Cargo.toml": "[package]\nname = 'm'\n[lib]\nproc-macro = true\n"})
        self.assertRule(res, "STG-016", S.INFO)

