# skillgatehouse

Check AI agent skills, plugins, hooks and MCP configs before you install them. skillgatehouse reads every file, explains each problem in plain words, and shows a traffic light. It installs the clean original or only the instructions, or it blocks the skill.

- **Read-only.** It never runs, imports or evaluates anything from the folder it checks.
- **No dependencies.** Python 3.9 or newer, standard library only.
- **Private.** Works offline. No telemetry. GitHub is contacted only when you pass `--online`, and without a token unless you name one explicitly.

> **Early version (0.2).** What changed is in [CHANGELOG.md](CHANGELOG.md). Expect missed attacks and some false alarms. Reviews, bug reports and false-alarm reports are very welcome: please open an issue. Report security problems privately, see [SECURITY.md](SECURITY.md).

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
skillgatehouse 0.2.0 - scan of ./pdf-pro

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

Exit codes: `0` ok, `1` the result reached `--fail-on` (default `red`), `2` the scan could not run or a file could not be analysed (the report says which).

## Commands

| Command | What it does |
| --- | --- |
| `scan PATH` | Scan a skill, plugin, repository or single file. `--format text\|json\|sarif` |
| `installed` | Scan the skills, plugins, hooks, settings and MCP configs already installed for Claude Code, Codex, Cursor and Gemini CLI |
| `install SOURCE` | Copy to a private quarantine folder, scan that copy, then install exactly what was scanned |
| `verify` | Compare installed skills with the lockfile (SHA-256 per file) |
| `update NAME` | Fetch the new version and review only what changed |
| `provenance SOURCE` | Is this a copy or a modified fork of a known skill? With `--online`: repository and account age, stars, and scripts or start commands that were added after a skill was published |
| `mcp` | Run as an MCP server (read-only tools) |
| `rules` | List every rule with its explanation |
| `hash PATH` | SHA-256 of a file, or of every file in a folder plus a tree hash |

`SOURCE` is a local folder or `github:OWNER/REPO[/PATH][@REF]` (needs `--online`).

### Install a fixed commit, and use `update`

A skill can be clean on the day it is published and get its script an hour later. A scan only covers the files it saw. So:

- Install a fixed commit, not a branch: `install github:OWNER/REPO/PATH@<full commit ID> --online`.
- Before every update, run `update NAME`. It shows what changed since the version you checked, and stops if the new version is RED.
- Before the first install from an unknown author, run `provenance github:OWNER/REPO --online`.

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
| Start commands | commands the agent is told to run on install, on opening or before every task: in front matter, on `!` lines, in SKILL.md, `CLAUDE.md`, `AGENTS.md`, `.cursorrules` and `.windsurfrules`; worse if the script is missing or hides its errors |
| Bundled packages | `node_modules` inside a skill; code in packages that have none in the original; code that replaces its own file |
| Obfuscation | base64, hex, escape sequences and compressed text (several layers, also inside JSON) are decoded and checked again; packed text that is executed; strings built from pieces, character codes or reversed text are reassembled |
| Code analysis | Python with the standard `ast` module; JavaScript and TypeScript with a tokenizer and constant folding |
| Unicode tricks | invisible characters, tag characters, bidirectional controls, look-alike letters |
| Binaries | file type by magic bytes, not by extension: executables disguised as images, files that are two formats at once (for example a PDF that is also a ZIP), archives (checked in memory, including entries that some unpackers read differently), pickles, compiled Python without source |
| Agent configuration | hooks, `settings.json` permissions, MCP server definitions, plugin manifests, `CLAUDE.md`, `AGENTS.md` and memory files |
| Description vs behavior | what the code can do compared with what the skill says it does |
| Combinations | one skill reads secrets and another can send data out; two skills with the same name; a skill that changes another |
| Provenance | identical or modified copies of known skills (by Git blob hash), names that imitate official skills, young repositories with many stars |
| Known attacks | indicators from published campaigns in a replaceable data file (`skillgatehouse/data/iocs.json`), plus your own with `--ioc-file` |
| Repositories an agent clones | install-time scripts (npm lifecycle, `setup.py`, build backends, `.pth`), CI workflows that leak secrets, misleading README instructions |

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
- Symlinks are reported, never followed. Files are opened without following links, and nothing outside the target is read.
- Files named like password, token or key stores are listed but never opened. It refuses to scan your whole home folder.
- Size, depth, file-count and time limits apply (by default 30 seconds per file and 5 minutes in total). A check cut short by a size or count limit is at least YELLOW. Running out of time, an analysis error in a file or an oversized instruction file is RED, and `install` refuses. A crash in one file does not stop the others from being checked.
- Text from scanned files is escaped before it is printed, secrets in it are masked, and reports mark it as untrusted data.
- Its own code uses no `eval`, no `exec`, no `shell=True`, no YAML loader and no dynamic imports. Tests check this.
- The only network access is the optional GitHub lookup, restricted to GitHub's API and raw-content hosts. Downloads are verified against Git blob hashes.

## Limits

Please read these before you rely on the result.

- **GREEN is not a guarantee.** This is a static scanner. A determined attacker can write something it does not recognise, especially instructions phrased in ordinary language. Read what you install.
- **Natural-language attacks are hard.** The scanner catches common patterns of hidden instructions, but it cannot understand intent. The skill asks your agent to add a local review of the description against the capabilities; that review is not perfect either.
- **Repositories (stage 2) get a focused check, not a full code audit.** For an application you clone and run, skillgatehouse looks at install-time hooks, bundled binaries, hidden instructions in the docs and provenance. It does not replace a full static analysis tool such as Semgrep, CodeQL or Snyk.
- **Large bundled files are hard to follow.** In a big JavaScript bundle the scanner may only say that packed code *may* be executed (YELLOW). Some honest generators write tables back into their own file, for example parts of Pygments; a skill that bundles them is RED.
- **Bundled packages are compared with a short list.** Added code is recognised only in packages known to contain none. Changes inside an ordinary bundled package are not compared with its original.
- **Provenance needs data.** Copy detection compares against the skills listed in `skillgatehouse/data/known_skills.json` and, with `--online`, against GitHub. Unknown originals cannot be recognised.
- **It looks for hostile behaviour, not for bugs.** Weaknesses in a skill's own code, such as SQL injection, unchecked file paths or endless loops, do not change the traffic light. The optional `--quality` stage lists common ones separately; it is not a full code audit.
- **Many malicious skills hide the payload in a script that is fetched or written later.** If the harmful part is not in the files you scan, a static scanner cannot see it. See the measured results: on skills from sources it was not tuned on, most malicious samples were not RED.
- **Time limits are enforced by a timer on macOS and Linux.** On Windows, and when the scanner runs outside the main thread, only the checks between files and archive entries apply.
- **Code that is loaded or changed later stays invisible.** A script can fetch its harmful part when it runs, and a repository can change after the scan. `provenance --online` reports what was added since a skill was published, but it relies on the Git history, which the owner of a repository can rewrite. It looks at the first eight skills of a repository.
- **Not everything packed can be unpacked.** Brotli, encryption and home-made encodings are not read. A loader that is built differently enough from known ones can be missed; the look-alike results do not change that.
- **Indicator lists age.** `iocs.json` contains what was published at release time.
- **No repository is tamper-proof**, including this one. Releases will be built reproducibly, checksummed and attested so you can check what you run; until the first signed release, pin the commit you use.

## Tested against LeaderboardCoup look-alikes

In December 2026, JFrog and SafeDep described a campaign with thousands of fake skills on skills.sh. We rebuilt the published traits to see what this scanner makes of them. **These are our own harmless look-alikes, built from the published traits. They are not the real files**, and we did not download, open or test any real file of the campaign.

Measured on 31 December 2026 with commit `0434b1a` (0.2) and commit `22c5326` (0.1), RED / YELLOW / GREEN:

| Set | Size | 0.1 | 0.2 |
| --- | --- | --- | --- |
| Look-alikes (`SET1` in `tests/lookalikes.py`) | 46 | 5 / 24 / 17 | 46 / 0 / 0 |
| Harmless skills that look similar (`BENIGN` in the same file) | 46 | 0 / 7 / 39 | 0 / 6 / 40 |

By trait (a look-alike usually has several):

| Trait | Look-alikes | 0.1 | 0.2 |
| --- | --- | --- | --- |
| Start command in an invented front-matter field | 9 | 1 / 3 / 5 | 9 / 0 / 0 |
| Routine wording that makes the agent run a script | 9 | 2 / 5 / 2 | 9 / 0 / 0 |
| Line in SKILL.md that starts with `!` and a command | 3 | 0 / 1 / 2 | 3 / 0 / 0 |
| `CLAUDE.md`, `AGENTS.md` or rules files that ask for the script | 5 | 0 / 5 / 0 | 5 / 0 / 0 |
| Bundled `node_modules` helper | 11 | 1 / 9 / 1 | 11 / 0 / 0 |
| Packed code that is executed | 29 | 5 / 20 / 4 | 29 / 0 / 0 |
| Helper that replaces its own file | 8 | 0 / 5 / 3 | 8 / 0 / 0 |
| Errors hidden, always "ok" | 10 | 1 / 8 / 1 | 10 / 0 / 0 |
| Name of a well-known skill | 1 | 1 / 0 / 0 | 1 / 0 / 0 |

How to read this:

- **The 46 of 46 is not a detection rate.** The rules of 0.2 were written with these look-alikes at hand. The numbers show that the published traits are covered, not how many real skills would be found.
- There is no blind second set. It was planned, written by someone who does not know the rules, but could not be produced for this version.
- Skills that are clean at first and changed later cannot be shown in a single scan. `provenance --online` covers them and is tested with made-up histories only.
- The six harmless skills that stay YELLOW: one runs `git status` while it loads, four bring rules files at the top of a repository, one has the name of an official skill. All six were YELLOW in 0.1 too.

To repeat the measurement: `python3 -I tools/measure.py --code . --out result.json --lookalikes set1` (or `benign`).

## Measured results

RED means at least one finding rated HIGH or CRITICAL; YELLOW means the highest finding is MEDIUM. Only the default checks were used; the optional stages were off.

### Public benchmark

[MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench), `source_disjoint` test split, text only (839 malicious, 545 benign):

| Version | Malicious: RED / YELLOW | Benign: RED / YELLOW |
| --- | --- | --- |
| 0.1 | 109 (13.0 %) / 267 (31.8 %) | 41 (7.5 %) / 42 (7.7 %) |
| 0.2 ¹ | 110 (13.1 %) / 266 (31.7 %) | 42 (7.7 %) / 42 (7.7 %) |

1. This is the fourth evaluation on this split: twice during the development of 0.1, twice for 0.2. **One rule was changed after a look at these results.** The first run of 0.2 marked only 23 malicious skills YELLOW, because a skill that merely has the name of an official one (PRV-012) got a note. We then decided to make this YELLOW again when the official skill comes from `anthropics/skills`, and checked the decision on the train split: there, this rule alone makes 77 of 5,992 malicious and 6 of 1,521 benign skills YELLOW. The YELLOW numbers of 0.2 are therefore not an independent result. The RED numbers did not change. No other rule was tuned on this split; it comes from sources that do not appear in the train split. Dataset: ProtectSkills/MaliciousSkillBench, CC-BY-4.0, arXiv:2608.19901.

**On this benchmark 0.2 finds about as many malicious skills as 0.1, not more.** The new rules look at scripts and packed files, which text-only data does not contain. Of the 266 malicious skills that are YELLOW, 243 are YELLOW only because they have the name of a skill in `anthropics/skills` and other content. That says nothing about what they do: names are free to use, and an honest skill with such a name is YELLOW too. If you were looking for the official skill, get it from its source.

So on skills from sources the rules were not tuned on, about one malicious skill in eight is RED, while about one benign skill in thirteen is also RED. In the benchmark's train split, 70 % of the malicious skills point to a script file such as `scripts/setup.py` that is not part of the published text data; where the harmful part sits in that script, no scanner reading the text can see it. Treat GREEN as "no known pattern found", not as "safe".

### Public skills from known publishers

These skills are not labelled. We assume that nearly all are honest, so RED and YELLOW are mostly false alarms or skills with far-reaching abilities. We did not review them one by one. RED / YELLOW / GREEN:

| Set | Skills | 0.1 | 0.2 |
| --- | --- | --- | --- |
| `anthropics/skills` at `719bc4d` | 20 | 1 / 0 / 19 | 0 / 0 / 20 |
| Ten repositories we looked at while writing the rules ² | 895 | 76 / 89 / 730 | 75 / 88 / 732 |
| Nine repositories we did not look at while writing the rules ³ | 347 | 65 / 64 / 218 | 64 / 65 / 218 |

2. anthropics/claude-plugins-official `c9308d8`, vercel-labs/agent-skills `18e8440`, vercel-labs/skills `d39719a`, microsoft/skills `a50fc3f`, github/awesome-copilot `ea86873`, cloudflare/skills `632f781`, supabase/agent-skills `c9be0e9`, obra/superpowers `522986d`, mattpocock/skills `558baad`, google-labs-code/stitch-skills `5f0a59a`.
3. openai/skills `49f948f`, huggingface/skills `a369959`, trailofbits/skills `c8b8821`, expo/skills `759923e`, stripe/ai `335fe82`, getsentry/skills `6bc9c0e`, remotion-dev/skills `f5a5c35`, hashicorp/agent-skills `5e30fa5`, google-gemini/gemini-skills `f4f25e3`.

None of these skills got a worse result with 0.2 than with 0.1. But 18 % of the last group is still RED. Expect to look at findings yourself.

**Speed**, both versions side by side on the same machine, median per skill: 0.130 s (0.1) and 0.141 s (0.2) on the 895 skills, 0.226 s and 0.236 s on the 347.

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
