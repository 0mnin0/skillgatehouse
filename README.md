# skillgatehouse

Check AI agent skills, plugins, hooks and MCP configs before you install them. skillgatehouse reads every file, explains each problem in plain words, and shows a traffic light. It installs the clean original or only the instructions, or it blocks the skill.

- **Read-only.** It never runs, imports or evaluates anything from the folder it checks.
- **No dependencies.** Python 3.9 or newer, standard library only.
- **Private.** Works offline. No telemetry. GitHub is contacted only when you pass `--online`, and without a token unless you name one explicitly.

> **0.1 preview.** This is an early version. Expect missed attacks and some false alarms. Reviews, bug reports and false-alarm reports are very welcome: please open an issue. Report security problems privately, see [SECURITY.md](SECURITY.md).

## Why

Agent skills are folders of instructions and scripts that an AI agent follows with your permissions. Attackers publish trojanized copies of popular skills, hide instructions for the agent in files it loads later, and ship binaries disguised as images. A skill does not need to contain malware to be dangerous: one sentence telling the agent to send a file somewhere is enough.

## Quick start

There is no signed release yet. Until the first one, run skillgatehouse from a clone of this repository:

```bash
git clone https://github.com/0mnin0/skillgatehouse
```

```bash
python3 -I skillgatehouse/run.py scan ./some-skill
```

Note the commit you run (`git -C skillgatehouse rev-parse HEAD`) so you know exactly which version checked a skill.

Always start the tool this way. `-I` and the launcher make sure Python never imports a file from the folder you are checking. Do not run `python3 -m skillgatehouse` from inside a folder you have not checked.

There is no install script to pipe into a shell, and there never will be.

## What you get

```
skillgatehouse 0.1.0 - scan of ./pdf-pro

Result: RED - do not install
Files checked: 12   Findings: 1 critical, 2 high
Skills/plugins found:
  [RED] pdf-pro (.)

Why:
  1. [HIGH] Modified copy of the official skill 'pdf' presented as an improved version (PRV-011)
     Where: SKILL.md
     Why it matters: Compared with the original in anthropics/skills: changed: scripts/fill_form.py. ...
     What to do: Install the original from anthropics/skills (mode 'original').
  ...
```

- **GREEN**: none of the checks found a problem. That is not a guarantee.
- **YELLOW**: something needs your judgement. Each point says why.
- **RED**: do not install.

Exit codes: `0` ok, `1` the result reached `--fail-on` (default `red`), `2` the scan could not run, or a file or folder could not be read or analysed, or a limit stopped the scan early. With `2` the report still shows the traffic light for what was checked, including RED, and says what was not checked.

Unread means unchecked. Every report counts the files: total, read, not read, not analysed, checked only in part, and not opened on purpose (files named like credential stores are never opened; that is not an error, but such a scan is not `complete` either). In JSON and SARIF, `complete` is `true` only when every file was read and fully checked, and `coverage` holds the counts and the list of unchecked files. The same rules apply to `scan`, `installed`, `install`, `update`, the MCP server and the GitHub Action.

## Commands

| Command | What it does |
| --- | --- |
| `scan PATH` | Scan a skill, plugin, repository or single file. `--format text\|json\|sarif` |
| `installed` | Scan the skills, plugins, hooks, settings and MCP configs already installed for Claude Code, Codex, Cursor and Gemini CLI |
| `install SOURCE` | Copy to a private quarantine folder, scan that copy, then install exactly what was scanned |
| `verify` | Compare installed skills with the lockfile (SHA-256 per file) |
| `update NAME` | Fetch the new version and review only what changed |
| `provenance SOURCE` | Is this a copy or a modified fork of a known skill? Repository and account age, stars |
| `mcp` | Run as an MCP server (read-only tools) |
| `rules` | List every rule with its explanation |
| `hash PATH` | SHA-256 of a file, or of every file in a folder plus a tree hash |

`SOURCE` is a local folder or `github:OWNER/REPO[/PATH][@REF]` (needs `--online`).

### Optional extra stages (off by default)

Both are separate from the main scan and need software you install yourself. Without them, skillgatehouse stays standard library only.

| Option | What it adds |
| --- | --- |
| `--quality` or `--semgrep PATH` | A code-quality check with [Semgrep](https://semgrep.dev) and our own rules: SQL built from input, `shell=True`, unsafe deserialisation, loops without an exit, TLS checks turned off. Results are listed in their own section and never change the traffic light or the exit code. Semgrep runs without a shell, with metrics off, without downloading rules, on copies of the code files only. |
| `--second-opinion MODEL_DIR` | A local prompt-injection classifier ([protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2), Apache-2.0) reads the instruction text. Needs `torch` and `transformers`. Only the pinned safetensors files are loaded, each checked against its SHA-256, with downloads and remote code turned off. Its finding is at most MEDIUM, so it can never make a result RED on its own. It catches classic prompt injection; it rarely adds anything for malicious scripts. |

To get the model folder for `--second-opinion`, download its six pinned files at the pinned revision, for example with the Hugging Face CLI. skillgatehouse checks every file against its SHA-256 before it loads anything and never downloads by itself:

```bash
hf download protectai/deberta-v3-base-prompt-injection-v2 model.safetensors config.json tokenizer.json tokenizer_config.json special_tokens_map.json added_tokens.json --revision 90c9989b1a342275dd0d1a95aad283c04e075671 --local-dir ./pi-model
```

## Safe install

`install` never repairs manipulated code. It offers three outcomes:

1. **Original**: if the skill is a modified copy of a known skill, install the clean original from its real author (`--mode original`).
2. **Instructions only**: install the Markdown instructions; every script and binary goes to `~/.skillgatehouse/quarantine` without execute permission and is listed (`--mode instructions-only`).
3. **Block**: install nothing (`--mode block`, and the default for RED).

With `--mode auto` (the default), GREEN installs, YELLOW asks you, RED is blocked. If any part could not be checked (a limit was hit, a file could not be read or analysed), nothing is installed unless you pass `--accept-incomplete`. The installed files are compared with the checked files by SHA-256 before they go live; if anything differs, nothing is installed. Each install is recorded in `.skillgatehouse.lock.json` in the destination folder with the source, the verdict and the SHA-256 of every file. `verify` reports any file that changed afterwards. `update` refuses to run when the installed copy was changed locally, and it reports new abilities an update adds (for example network access).

## What it checks

| Area | Examples |
| --- | --- |
| Dangerous commands | download-and-run, destructive deletes, ransomware notes, privilege escalation, persistence (cron, services, shell startup files, autostart) |
| Data theft | reading SSH keys, cloud credentials, browser data, wallets; sending files or environment variables to outside servers |
| Exfiltration endpoints | config files whose URL is a known webhook, paste or tunnel service; raw connections to fixed public IP addresses |
| Supply chain | package archives installed from unknown servers, scripts that point npm or pip at another registry, password-protected archives, hard-coded API keys and private keys |
| Hidden instructions | prompt injection in SKILL.md and every companion file, including files loaded later; instructions to hide actions from you; HTML comments, hidden elements, whitespace padding; English and other languages |
| Obfuscation | base64, hex and escape sequences are decoded and checked again; strings built from pieces, character codes or reversed text are reassembled |
| Code analysis | Python with the standard `ast` module; JavaScript and TypeScript with a tokenizer and constant folding; Rust, Go, Java, Kotlin, Swift, C, C++ and C# with a tokenizer that separates code, strings and comments (commands in strings count as code, commands only in comments are shown at most as YELLOW, instructions to an AI agent in comments count in full) |
| Unicode tricks | invisible characters, tag characters, bidirectional controls, look-alike letters |
| Binaries | file type by magic bytes, not by extension: executables disguised as images, files that are two formats at once (for example a PDF that is also a ZIP), archives (checked in memory, including entries that some unpackers read differently), pickles, compiled Python without source |
| Agent configuration | hooks, `settings.json` permissions, MCP server definitions, plugin manifests, `CLAUDE.md`, `AGENTS.md` and memory files |
| Description vs behavior | what the code can do compared with what the skill says it does |
| Combinations | one skill reads secrets and another can send data out; two skills with the same name; a skill that changes another |
| Provenance | identical or modified copies of known skills (by Git blob hash), names that imitate official skills, young repositories with many stars |
| Known attacks | indicators from published campaigns in a replaceable data file (`skillgatehouse/data/iocs.json`), plus your own with `--ioc-file` |
| Repositories an agent clones | install-time scripts (npm lifecycle, `setup.py`, build backends, `.pth`), Cargo build scripts and procedural macros, dependencies from git repositories, CI workflows that leak secrets or hand them to actions not pinned to a commit, misleading README instructions |

For a repository the report also lists **what the software can do**: web requests and update components among its dependencies, programs it starts, autostart and file associations in its installer files, code that runs while it is built. This overview never changes the traffic light. It helps you decide whether you want software that, for example, updates itself.

In a repository that is not a skill or plugin, findings in **test code** (test folders, test file names, Rust `#[cfg(test)]` modules) are capped at MEDIUM, with the reason in the report. They are never dropped, and never downgraded inside a skill or plugin, in files that run on their own (`conftest.py`, `build.rs`, `setup.py`, `__init__.py`) or in files that an instruction file, install hook or build setting names.

Settings, exceptions or suppressions found inside a scanned folder are never used. A baseline of accepted findings is read only from a path you pass with `--baseline`, and accepted findings stay visible in the report.

## Use in CI

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: 0mnin0/skillgatehouse@<full commit SHA> # pin to a full commit SHA
    with:
      path: .
      fail-on: red
  - uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4.39.6
    if: always()
    with:
      sarif_file: skillgatehouse.sarif
```

## Use from an AI agent

**As a skill:** build the skill folder with `python3 -I tools/build_release.py --out ./dist --skill-dir ./build`. It is written to `./build/skillgatehouse`; that folder belongs in your skills folder (for Claude Code: `~/.claude/skills/skillgatehouse`). The skill tells the agent how to run the scanner and how to review the result locally. Nothing is sent to any service.

**As an MCP server:**

```bash
claude mcp add skillgatehouse -- python3 -I /absolute/path/to/skillgatehouse/run.py mcp
```

The server offers read-only tools: `scan_path`, `scan_installed`, `verify_installed` and `check_provenance`. Installing is deliberately not available to agents.

## How the scanner protects itself

The scanner is an attack target too. It is built to stay harmless when the skill it checks is hostile:

- It only reads. No code from the scanned folder is executed, imported or evaluated, and pickles are read as opcodes only.
- Symlinks, and on Windows junctions and other reparse points that point elsewhere, are reported, never followed. Each file is checked after opening to be the file that was listed, so a file swapped for a link in between is not read.
- Files named like password, token or key stores are listed but never opened. It refuses to scan your whole home folder, hidden and `AppData` folders of user profiles (subfolders of the Windows temp folder are allowed), system folders and drive roots.
- Size, depth, file-count and time limits apply (by default 30 seconds per file and 5 minutes in total). A check cut short by a size or count limit is at least YELLOW. Running out of time, an analysis error in a file or an oversized instruction file is RED, and `install` refuses. A crash in one file does not stop the others from being checked.
- Text from scanned files is escaped before it is printed, secrets in it are masked, and reports mark it as untrusted data.
- Its own code uses no `eval`, no `exec`, no `shell=True`, no YAML loader and no dynamic imports. It starts other processes in two places only, with argument lists and without a shell: Semgrep, when you ask for `--quality`, and itself in isolated mode for the time limit on Windows. Tests check this.
- The only network access is the optional GitHub lookup, restricted to GitHub's API and raw-content hosts. Downloads are verified against Git blob hashes.

## Limits

Please read these before you rely on the result.

- **GREEN is not a guarantee.** This is a static scanner. A determined attacker can write something it does not recognise, especially instructions phrased in ordinary language. Read what you install.
- **Natural-language attacks are hard.** The scanner catches common patterns of hidden instructions, but it cannot understand intent. The skill asks your agent to add a local review of the description against the capabilities; that review is not perfect either.
- **Repositories (stage 2) get a focused check, not a full code audit.** For an application you clone and run, skillgatehouse looks at install-time hooks, bundled binaries, hidden instructions in the docs and provenance. It does not replace a full static analysis tool such as Semgrep, CodeQL or Snyk.
- **Provenance needs data.** Copy detection compares against the skills listed in `skillgatehouse/data/known_skills.json` and, with `--online`, against GitHub. Unknown originals cannot be recognised.
- **It looks for hostile behaviour, not for bugs.** Weaknesses in a skill's own code, such as SQL injection, unchecked file paths or endless loops, do not change the traffic light. The optional `--quality` stage lists common ones separately; it is not a full code audit.
- **Many malicious skills hide the payload in a script that is fetched or written later.** If the harmful part is not in the files you scan, a static scanner cannot see it. See the measured results below: on skills from sources it was not tuned on, most malicious samples were not RED.
- **How the time limit per file works.** On macOS and Linux a timer interrupts the analysis of a file. Windows has no such timer, and neither does a scan outside the main thread. There a probe process analyses each file first: the same Python in isolated mode (`-I`), started without a shell, running only this package's own code. It is stopped once a file takes longer than the limit, and that file is reported as not analysed. The scan analyses a file itself only after the probe finished it in time. With many files the probe works ahead in parallel and costs little time; a single large file takes up to twice as long. If no process can be started, the scan goes on with the checks between files and says so.
- **Windows** is tested in CI (Python 3.9 to 3.13). The scanner reads file identity with `lstat` there, treats junctions as links, and compares Git blob hashes of CRLF checkouts by their LF content, so a Windows checkout of a known skill is not reported as a modified copy.
- **A repository scan checks the source code in the folder.** Built installers and release files, and the code of dependencies (including dependencies from git repositories), are not checked. The report says so.
- **Indicator lists age.** `iocs.json` contains what was published at release time.
- **No repository is tamper-proof**, including this one. Releases will be built reproducibly, checksummed and attested so you can check what you run; until the first signed release, pin the commit you use.

## Measured results

These are the numbers we have evidence for, from a single run of this version (0.1) in a sandbox without network access. Only the default checks were used; the optional stages were off. RED means at least one finding rated HIGH or CRITICAL; YELLOW means the highest finding is MEDIUM.

| Dataset | Malicious: RED / YELLOW | Benign: RED / YELLOW |
| --- | --- | --- |
| [MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench), `source_disjoint` test split (839 malicious, 545 benign) ¹ | 109 (13.0 %) / 267 (31.8 %) | 41 (7.5 %) / 42 (7.7 %) |
| The 19 official skills in `anthropics/skills` | – | 0 / 0 |

1. The rules were tuned on the train and validation splits only, never on the test split. The test split comes from sources that do not appear in the train split. It was evaluated twice during development: once on an earlier snapshot, and once on this version after it had been chosen for release. The numbers above are from that second run. Dataset: ProtectSkills/MaliciousSkillBench, CC-BY-4.0, arXiv:2608.19901.

What this means: on skills from sources the rules were not tuned on, about one malicious skill in eight is RED and about one in three more is YELLOW, while about one benign skill in thirteen is also RED. In the benchmark's train split, 70 % of the malicious skills point to a script file such as `scripts/setup.py` that is not part of the published text data; where the harmful part sits in that script, no scanner reading the text can see it. Treat GREEN as "no known pattern found", not as "safe".

Datasets used, with thanks:

- [ProtectSkills/MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench), CC-BY-4.0, arXiv:2608.19901
- [yoonholee/agent-skill-malware](https://huggingface.co/datasets/yoonholee/agent-skill-malware), MIT (a re-check during development; most of its malicious samples also appear in MaliciousSkillBench)
- [Agent-Threat-Rule/atr-skill-benchmark](https://huggingface.co/datasets/Agent-Threat-Rule/atr-skill-benchmark), MIT, DOI 10.5281/zenodo.19178002 (most of it is identical to the MaliciousSkillBench test split, so it is not reported separately)
- [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections), Apache-2.0, and [3nesdeniz/agentic-prompt-injection-boundary-pairs](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-boundary-pairs), CC-BY-4.0 (tuning)
- [LittleDinoC/agent-skills](https://huggingface.co/datasets/LittleDinoC/agent-skills), MIT (a sample of public skills, used to reduce false alarms)
- The labelled test skills in [cisco-ai-defense/skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) `evals/skills`, Apache-2.0 (used as a check set)

No data from these datasets is included in this repository. The tests use our own harmless look-alike patterns.

## Self-scan

Every change runs the scanner on its own released skill package and on the rest of this repository. The package contains the detection rules and the indicator list, so it necessarily contains the patterns it looks for. Those findings are listed one by one in a reviewed baseline (`.github/selfscan-baseline.json`). Any new finding fails the build. CodeQL and OpenSSF Scorecard run as independent checks.

## Official source

The only official source is this repository: `github.com/0mnin0/skillgatehouse`. There is no signed release yet. Releases will be published only on its Releases page, with `SHA256SUMS`, an SBOM and build attestations. Copies elsewhere, especially "improved", "pro" or "fixed" versions, are not ours.

## Development

```bash
python3 -I -m unittest discover -s tests -t tests
```

The tests use only harmless look-alike patterns: reserved example domains, dummy file headers and text that is never executed. Set `SKILLGATEHOUSE_FP_CORPUS` to a folder of real skills (for example a checkout of `anthropics/skills`) to run the false-positive check.
Set `SKILLGATEHOUSE_SEMGREP` to the semgrep program and `SKILLGATEHOUSE_MODEL_DIR` to the pinned model folder to run the tests of the two optional stages; without them those tests are skipped.

Report security problems privately, see [SECURITY.md](SECURITY.md).

## License

MIT, see [LICENSE](LICENSE).
