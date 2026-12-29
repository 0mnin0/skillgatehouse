# Changelog

## 0.2.0 (not released yet)

This version was written after the LeaderboardCoup campaign on skills.sh (December 2026, reported by JFrog and SafeDep).

### Added

- **Packed code that is executed.** Raw deflate, several layers of compression and JSON fields inside packed data are unpacked and checked, with limits on size, number of layers and fields. In JavaScript and Python the scanner follows unpacked text to the place where it is run (JS-015, PY-002, PY-005), also across functions, callbacks and two files. Unpacking alone is not a finding. Compression the standard library cannot read (for example Brotli) is reported as not readable (ENC-003), and data that hits a limit as not fully checked (ENC-004).
- **Start commands.** Commands the agent is told to run when a skill is installed, opened or used for any task: in front-matter fields (MAN-022), on lines that begin with `!` (MAN-023), and in SKILL.md, `CLAUDE.md`, `AGENTS.md`, `.cursorrules` or `.windsurfrules` (NLI-010). If the named script is missing, the finding is HIGH.
- **A start command whose script hides its errors and always reports success** (CMB-002). Hiding errors alone is not a finding.
- **Bundled `node_modules`.** A note that they are there (PKG-001), and HIGH when a package that has no code in its original contains code (PKG-002). The list is in `data/codefree_packages.json`, with sources.
- **Code that replaces its own file** or a bundled package (JS-016, PY-020).
- **Indicators** of the LeaderboardCoup campaign. Every value names its source and a confidence. Services that honest software uses too are context only.
- **Skills that change after publication.** `provenance --online` compares each skill with its first published version and reports a start command (PRV-025) or scripts (PRV-026) that were added later.
- More official sources in `data/known_skills.json`: skills from Microsoft, Cloudflare, Vercel, Supabase, Remotion, mattpocock and obra whose names were copied in the campaign, plus the current `anthropics/skills`.
- `tools/measure.py` and `tests/lookalikes.py`: the look-alikes and the script behind the numbers in the README.

### Changed

- A skill that only has the same name as a well-known one gets a note (PRV-012, LOW). Before, this was MEDIUM or HIGH. This lowers the number of false alarms and also the number of malicious skills marked YELLOW: on the `source_disjoint` split of MaliciousSkillBench it fell from 267 to 23 of 839 (RED: 109 to 110).
- Copies of skills from the newly added sources are a note unless a script was changed or the name claims to be an improved version, because many honest authors adapt them.
- INJ-001, INJ-004, INJ-006 and INJ-013 no longer read a description ("unless Anthropic has authorized the organization") as an instruction or a claim.
- A fetched or decoded argument for a fixed, ordinary program such as `git` is MEDIUM (PY-021) instead of CRITICAL.
- Creating a `vm` context or running a fixed text in it is no longer reported like running unknown code.

### Fixed

- The official skill `claude-api` was RED with 0.1 on the `anthropics/skills` commit of December 2026.

## 0.1.0 (preview)

First public version: scan, safe install, verify, update, provenance, MCP server, and SARIF output for CI.
