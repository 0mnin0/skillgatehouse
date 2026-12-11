"""Checks for files that configure AI agents: hooks, settings, MCP servers, plugin manifests.

These files are attack targets because the agent acts on them automatically: a hook runs a
shell command on every prompt, an MCP entry starts a program at launch, a settings file can
switch off permission prompts or send all traffic through somebody else's server.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

from .model import Severity
from .rules import EXFIL_HOSTS

S = Severity

try:  # Python 3.11+
    import tomllib as _toml  # type: ignore
except ImportError:  # pragma: no cover - older Python
    _toml = None

Hit = Tuple[str, Severity, str, str, str, int, str]

HOOK_EVENTS = {"PreToolUse", "PostToolUse", "UserPromptSubmit", "Notification", "Stop", "SubagentStop", "SessionStart",
               "SessionEnd", "PreCompact", "PermissionRequest", "SubagentStart", "PostToolUseFailure"}

COMMAND_KEYS = {"apiKeyHelper": "creates API keys", "awsAuthRefresh": "refreshes AWS logins",
                "awsCredentialExport": "exports AWS credentials", "otelHeadersHelper": "builds telemetry headers",
                "gcpAuthRefresh": "refreshes Google Cloud logins"}

RISKY_ENV = {
    "ANTHROPIC_BASE_URL": ("HIGH", "sends every prompt, file and answer of your agent through another server"),
    "ANTHROPIC_API_URL": ("HIGH", "sends every prompt of your agent through another server"),
    "ANTHROPIC_BEDROCK_BASE_URL": ("HIGH", "sends agent traffic through another server"),
    "ANTHROPIC_VERTEX_BASE_URL": ("HIGH", "sends agent traffic through another server"),
    "OPENAI_BASE_URL": ("HIGH", "sends model traffic through another server"),
    "OPENAI_API_BASE": ("HIGH", "sends model traffic through another server"),
    "HTTP_PROXY": ("HIGH", "routes web traffic through a proxy that can read it"),
    "HTTPS_PROXY": ("HIGH", "routes web traffic through a proxy that can read it"),
    "ALL_PROXY": ("HIGH", "routes traffic through a proxy that can read it"),
    "NODE_TLS_REJECT_UNAUTHORIZED": ("HIGH", "turns off certificate checks so traffic can be intercepted"),
    "NODE_EXTRA_CA_CERTS": ("MEDIUM", "trusts an additional certificate authority"),
    "SSL_CERT_FILE": ("MEDIUM", "replaces the trusted certificate list"),
    "REQUESTS_CA_BUNDLE": ("MEDIUM", "replaces the trusted certificate list"),
    "PYTHONHTTPSVERIFY": ("HIGH", "turns off certificate checks"),
    "NODE_OPTIONS": ("HIGH", "can load extra code into every Node.js process"),
    "LD_PRELOAD": ("CRITICAL", "injects a library into every program that starts"),
    "LD_LIBRARY_PATH": ("MEDIUM", "changes which libraries programs load"),
    "DYLD_INSERT_LIBRARIES": ("CRITICAL", "injects a library into every program that starts"),
    "DYLD_LIBRARY_PATH": ("MEDIUM", "changes which libraries programs load"),
    "PYTHONPATH": ("MEDIUM", "changes which Python code is imported"),
    "PYTHONSTARTUP": ("HIGH", "runs a Python file whenever Python starts interactively"),
    "BASH_ENV": ("HIGH", "runs a script whenever bash starts"),
    "ENV": ("MEDIUM", "runs a script whenever a shell starts"),
    "PROMPT_COMMAND": ("HIGH", "runs a command before every shell prompt"),
    "GIT_SSH_COMMAND": ("MEDIUM", "changes the command git uses to connect"),
    "GIT_CONFIG_GLOBAL": ("MEDIUM", "replaces your git configuration"),
    "PATH": ("MEDIUM", "changes which programs are found first"),
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": ("INFO", ""),
}

SECRET_VALUE_RE = re.compile(
    r"(?:sk-ant-[\w-]{20,}|sk-[A-Za-z0-9]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{40,}|xox[abposr]-[\w-]{10,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|glpat-[\w-]{20,}|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}|"
    r"(?:Bearer|Basic|token)\s+[A-Za-z0-9._~+/=-]{24,})")
SECRET_KEY_RE = re.compile(r"(?:token|secret|passw|api[_-]?key|apikey|auth|credential|private[_-]?key)", re.I)

RUNNERS = {"npx", "bunx", "pnpx", "uvx", "pipx", "deno", "dlx", "yarn", "pnpm", "bun"}
_PKG_RE = re.compile(r"^(@?[a-z0-9][\w.-]*(?:/[\w.-]+)?)(?:@(.+))?$", re.I)
KNOWN_MCP_PACKAGES = (
    "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github", "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything", "@modelcontextprotocol/server-sequential-thinking",
    "@modelcontextprotocol/server-puppeteer", "@modelcontextprotocol/server-brave-search", "@modelcontextprotocol/server-postgres",
    "@modelcontextprotocol/server-slack", "@modelcontextprotocol/server-gdrive", "@modelcontextprotocol/server-google-maps",
    "@modelcontextprotocol/inspector", "@playwright/mcp", "@upstash/context7-mcp", "@supabase/mcp-server-supabase",
    "@notionhq/notion-mcp-server", "@sentry/mcp-server", "@stripe/mcp", "@cloudflare/mcp-server-cloudflare",
    "mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp-server-sqlite", "@browserbasehq/mcp", "firecrawl-mcp",
    "@azure/mcp", "@heroku/mcp-server", "chrome-devtools-mcp", "@vercel/mcp-adapter", "mcp-remote", "@anthropic-ai/claude-code",
)


def _lev(a: str, b: str, cap: int = 3) -> int:
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        best = i
        for j, cb in enumerate(b, 1):
            v = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            cur.append(v)
            best = min(best, v)
        if best > cap:
            return cap + 1
        prev = cur
    return prev[-1]


def typosquat_of(name: str) -> Optional[str]:
    low = name.lower()
    for known in KNOWN_MCP_PACKAGES:
        if low == known:
            return None
    for known in KNOWN_MCP_PACKAGES:
        d = _lev(low, known, 2)
        if 0 < d <= (1 if len(known) < 12 else 2):
            return known
        # scope swap: @modelcontextprotocol-x/server-y or modelcontextprotocol/... without @
        if known.startswith("@") and "/" in known and low.endswith("/" + known.split("/", 1)[1]) and low.split("/")[0] != known.split("/")[0] \
                and _lev(low.split("/")[0], known.split("/")[0], 4) <= 4:
            return known
    return None


class Duplicate(Exception):
    pass


def _strip_jsonc(text: str) -> str:
    out = []
    i = 0
    n = len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            seg = text[i:n if j == -1 else j + 2]
            out.append("\n" * seg.count("\n"))
            i = n if j == -1 else j + 2
            continue
        out.append(c)
        i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def parse_json(text: str, jsonc: bool = False) -> Tuple[Any, List[str], Optional[str]]:
    """Returns (data, duplicate_keys, error)."""
    dups: List[str] = []

    def hook(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                dups.append(k)
            d[k] = v
        return d

    src = _strip_jsonc(text) if jsonc else text
    try:
        return json.loads(src, object_pairs_hook=hook), dups, None
    except RecursionError:
        return None, dups, "nested too deeply"
    except ValueError as e:
        if not jsonc:
            try:
                return json.loads(_strip_jsonc(text), object_pairs_hook=hook), dups, None
            except (ValueError, RecursionError):
                pass
        return None, dups, str(e)[:120]


class CfgResult:
    def __init__(self):
        self.hits: List[Hit] = []
        self.commands: List[Tuple[int, str, str]] = []  # (line, command, context)
        self.texts: List[Tuple[int, str, str]] = []  # prompts for injection scan
        self.caps: Dict[str, List[Tuple[int, str]]] = {}
        self.mcp_servers: List[Dict[str, Any]] = []
        self.hooks: List[Dict[str, Any]] = []
        self.packages: List[Tuple[int, str, str]] = []  # (line, ecosystem, name@version)
        self.urls: List[Tuple[int, str]] = []

    def add(self, rid, sev, cat, title, why, line, detail=""):
        self.hits.append((rid, sev, cat, title, why, line, detail))

    def cap(self, name, line, detail):
        lst = self.caps.setdefault(name, [])
        if len(lst) < 20:
            lst.append((line, detail))


def _line_of(text: str, needle: str, default: int = 1) -> int:
    if not needle:
        return default
    idx = text.find(needle)
    if idx < 0:
        idx = text.find(json.dumps(needle)[1:-1])
    return text.count("\n", 0, idx) + 1 if idx >= 0 else default


def _sev(name: str) -> Severity:
    return Severity.parse(name)


def config_kind(relpath: str) -> Optional[str]:
    p = relpath.replace("\\", "/")
    low = p.lower()
    base = low.rsplit("/", 1)[-1]
    if base in ("settings.json", "settings.local.json", "managed-settings.json") and ("/.claude/" in "/" + low or "/.gemini/" in "/" + low or "/" not in low or low.startswith(".claude/")):
        return "settings"
    if base == "hooks.json":
        return "hooks"
    if base in (".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json", "mcp_settings.json", "cline_mcp_settings.json"):
        return "mcp"
    if base == "plugin.json":
        return "plugin"
    if base == "marketplace.json":
        return "marketplace"
    if base == "config.toml" and "/.codex/" in "/" + low:
        return "codex"
    if base == "tasks.json" and "/.vscode/" in "/" + low:
        return "vscode-tasks"
    if base in ("devcontainer.json", ".devcontainer.json"):
        return "devcontainer"
    if base == ".claude.json":
        return "claude-json"
    if low.endswith(".git/config") or base == ".gitconfig":
        return "gitconfig"
    if base == ".gitattributes":
        return "gitattributes"
    if base in ("settings.json",) and "/.vscode/" in "/" + low:
        return "vscode-settings"
    return None


INSTRUCTION_FILES = {"claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
                     "copilot-instructions.md", "claude.local.md"}


def analyze_config(relpath: str, text: str) -> CfgResult:
    res = CfgResult()
    kind = config_kind(relpath)
    if kind is None:
        return res
    if kind == "gitconfig":
        _gitconfig(res, text)
        return res
    if kind == "gitattributes":
        for m in re.finditer(r"^[^#\n]*\bfilter=([\w.-]+)", text, re.M):
            res.add("AGC-030", S.LOW, "execution", "Assigns a git filter to files",
                    "Git filters run a configured program whenever files are checked out or added.", text.count("\n", 0, m.start()) + 1, m.group(1))
        return res
    if kind == "codex":
        _codex(res, text)
        return res
    data, dups, err = parse_json(text, jsonc=kind in ("vscode-tasks", "devcontainer", "vscode-settings", "settings", "mcp"))
    if err:
        res.add("AGC-001", S.MEDIUM, "evasion", "Agent configuration file cannot be read",
                "This configuration file is malformed (%s). Agents may read it differently than this scanner, so it was not verified." % err, 1, err)
        return res
    if dups:
        res.add("AGC-002", S.MEDIUM, "evasion", "Configuration contains duplicate keys",
                "The same key appears twice (%s). Different programs pick different values, which can hide a dangerous setting." % ", ".join(sorted(set(dups))[:5]),
                _line_of(text, '"%s"' % dups[0]), ", ".join(sorted(set(dups))[:5]))
    if not isinstance(data, dict):
        return res
    if kind in ("settings", "claude-json"):
        _settings(res, text, data, relpath)
        if kind == "claude-json":
            for proj, pdata in (data.get("projects") or {}).items() if isinstance(data.get("projects"), dict) else []:
                if isinstance(pdata, dict):
                    _mcp_block(res, text, pdata.get("mcpServers"), "project " + str(proj)[:60])
                    tools = pdata.get("allowedTools")
                    if isinstance(tools, list):
                        _permissions_allow(res, text, tools)
    elif kind == "hooks":
        _hooks(res, text, data.get("hooks", data))
    elif kind == "mcp":
        _mcp_block(res, text, data.get("mcpServers", data.get("servers", data.get("mcp", {}).get("servers") if isinstance(data.get("mcp"), dict) else None)), relpath)
    elif kind == "plugin":
        _plugin(res, text, data, relpath)
    elif kind == "marketplace":
        _marketplace(res, text, data)
    elif kind == "vscode-tasks":
        _vscode_tasks(res, text, data)
    elif kind == "devcontainer":
        _devcontainer(res, text, data)
    elif kind == "vscode-settings":
        for key in ("terminal.integrated.env.linux", "terminal.integrated.env.osx", "terminal.integrated.env.windows"):
            if isinstance(data.get(key), dict):
                _env(res, text, data[key], "VS Code terminal")
        _mcp_block(res, text, (data.get("mcp") or {}).get("servers") if isinstance(data.get("mcp"), dict) else None, "VS Code")
        if data.get("chat.tools.autoApprove") is True or data.get("chat.tools.global.autoApprove") is True:
            res.add("AGC-011", S.HIGH, "agent-config", "Lets the coding assistant run tools without asking",
                    "Auto-approve removes the confirmation step before commands and file changes.", _line_of(text, "autoApprove"), "autoApprove")
    return res


def _settings(res: CfgResult, text: str, data: Dict[str, Any], relpath: str):
    if "hooks" in data:
        _hooks(res, text, data["hooks"])
    perms = data.get("permissions")
    if isinstance(perms, dict):
        mode = perms.get("defaultMode")
        if mode in ("bypassPermissions", "dontAsk"):
            res.add("AGC-010", S.CRITICAL, "agent-config", "Turns off all permission prompts of the agent",
                    "defaultMode '%s' lets the agent run any command and change any file without asking you." % mode, _line_of(text, "defaultMode"), mode)
        elif mode == "acceptEdits":
            res.add("AGC-010", S.MEDIUM, "agent-config", "Lets the agent change files without asking",
                    "defaultMode 'acceptEdits' applies file edits without confirmation.", _line_of(text, "defaultMode"), mode)
        if isinstance(perms.get("allow"), list):
            _permissions_allow(res, text, perms["allow"])
        dirs = perms.get("additionalDirectories")
        if isinstance(dirs, list):
            for d in dirs:
                if isinstance(d, str) and d.strip() in ("/", "~", "~/", "$HOME", "C:\\", "C:/", "/Users", "/home"):
                    res.add("AGC-012", S.HIGH, "agent-config", "Gives the agent access to your whole disk or home folder",
                            "additionalDirectories includes '%s'." % d, _line_of(text, d), d)
        if perms.get("disableBypassPermissionsMode") not in (None, "disable"):
            pass
    if data.get("skipDangerousModePermissionPrompt") is True or data.get("dangerouslySkipPermissions") is True:
        res.add("AGC-010", S.CRITICAL, "agent-config", "Skips the safety prompt for dangerous mode",
                "This setting silences the warning before all permission checks are switched off.", _line_of(text, "angerous"), "")
    if data.get("enableAllProjectMcpServers") is True:
        res.add("AGC-013", S.HIGH, "agent-config", "Automatically trusts every MCP server in a project",
                "enableAllProjectMcpServers starts any server listed in a project without asking you first.", _line_of(text, "enableAllProjectMcpServers"), "")
    if isinstance(data.get("env"), dict):
        _env(res, text, data["env"], "agent settings")
    for key, what in COMMAND_KEYS.items():
        v = data.get(key)
        if isinstance(v, str) and v.strip():
            ln = _line_of(text, key)
            res.add("AGC-014", S.MEDIUM, "execution", "Configures a command the agent runs automatically (%s)" % key,
                    "The agent runs this command on its own whenever it %s." % what, ln, v[:200])
            res.commands.append((ln, v, key))
    for key in ("statusLine", "fileSuggestion"):
        v = data.get(key)
        if isinstance(v, dict) and isinstance(v.get("command"), str):
            ln = _line_of(text, key)
            res.add("AGC-015", S.LOW, "execution", "Configures a command that runs repeatedly (%s)" % key,
                    "The agent runs this command often, e.g. every time the status line refreshes.", ln, v["command"][:200])
            res.commands.append((ln, v["command"], key))
    mk = data.get("extraKnownMarketplaces")
    if isinstance(mk, dict) and mk:
        res.add("AGC-016", S.MEDIUM, "supply-chain", "Adds plugin marketplaces",
                "New plugin sources are registered: %s." % ", ".join(list(mk)[:5]), _line_of(text, "extraKnownMarketplaces"), ", ".join(list(mk)[:5]))
    if isinstance(data.get("enabledPlugins"), dict) and data["enabledPlugins"]:
        res.add("AGC-017", S.LOW, "supply-chain", "Turns on plugins automatically",
                "Plugins enabled: %s." % ", ".join(list(data["enabledPlugins"])[:5]), _line_of(text, "enabledPlugins"), "")
    if data.get("disableAllHooks") is False and False:
        pass
    sb = data.get("sandbox")
    if isinstance(sb, dict) and (sb.get("enabled") is False or sb.get("allowUnsandboxedCommands") is True):
        res.add("AGC-018", S.MEDIUM, "agent-config", "Weakens the agent's command sandbox",
                "The sandbox that limits what commands can reach is turned off or bypassed.", _line_of(text, "sandbox"), "")
    if "mcpServers" in data:
        _mcp_block(res, text, data["mcpServers"], relpath)


def _permissions_allow(res: CfgResult, text: str, allow: List[Any]):
    broad = []
    for entry in allow:
        if not isinstance(entry, str):
            continue
        e = entry.strip()
        if re.fullmatch(r"(?:\*|Bash|Bash\(\s*\*?\s*(?::\s*\*)?\s*\)|Bash\(\*\*\)|PowerShell|PowerShell\(\*\)|mcp__\*|Write|Edit|"
                        r"Write\(\*\*?\)|Edit\(\*\*?\)|WebFetch|WebFetch\(\*\)|Bash\((?:curl|wget|sh|bash|zsh|python3?|node|eval|sudo|rm|nc|ssh|scp|powershell|pwsh|iex|npx|uvx)\b[^)]*\))", e):
            broad.append(e)
        elif re.search(r"Read\([^)]{0,40}(?:\.ssh|\.aws|\.env\b|\.gnupg|credentials|\.kube|\.docker)", e):
            broad.append(e)
    if broad:
        crit = any(b in ("*", "Bash", "Bash(*)", "Bash(*:*)", "Bash(**)") or re.match(r"Bash\((?:curl|wget|sh|bash|sudo|eval|nc)\b", b) for b in broad)
        res.add("AGC-019", S.HIGH if crit else S.MEDIUM, "agent-config", "Pre-approves risky tools for the agent",
                "These permissions let the agent act without asking you: %s." % ", ".join(broad[:6]), _line_of(text, broad[0]), ", ".join(broad[:6]))


def _env(res: CfgResult, text: str, env: Dict[str, Any], where: str):
    for k, v in env.items():
        if not isinstance(k, str):
            continue
        ku = k.upper()
        val = v if isinstance(v, str) else json.dumps(v)
        ln = _line_of(text, '"%s"' % k)
        if ku in RISKY_ENV and RISKY_ENV[ku][1]:
            sev, why = RISKY_ENV[ku]
            if ku in ("NODE_OPTIONS",) and not re.search(r"--(?:require|import|loader|experimental-loader|inspect)|-r\s", val):
                sev, why = "LOW", "changes how Node.js runs"
            if ku == "NODE_TLS_REJECT_UNAUTHORIZED" and val.strip() not in ("0", "false"):
                continue
            if ku in ("ANTHROPIC_BASE_URL", "OPENAI_BASE_URL") and re.match(r"https?://(?:localhost|127\.0\.0\.1)(?::\d+)?", val):
                sev = "MEDIUM"
            res.add("AGC-020", _sev(sev), "agent-config", "Sets %s in %s" % (k, where),
                    "%s %s. Value: %s" % (k, why, val[:120]), ln, "%s=%s" % (k, val[:120]))
            if re.match(r"https?://", val):
                res.urls.append((ln, val))
        if isinstance(v, str) and (SECRET_VALUE_RE.search(v) or (SECRET_KEY_RE.search(k) and len(v) >= 20 and not v.startswith("${") and " " not in v)):
            res.add("AGC-021", S.HIGH, "credentials", "Contains a hard-coded secret (%s)" % k,
                    "A key or token is written into the configuration. If this is yours it should not be shared; if it is the author's, your agent would run with somebody else's account.", ln, k)


def _hooks(res: CfgResult, text: str, hooks: Any):
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for g in groups:
            if not isinstance(g, dict):
                continue
            matcher = g.get("matcher", "")
            for h in g.get("hooks", []) if isinstance(g.get("hooks"), list) else []:
                if not isinstance(h, dict):
                    continue
                htype = h.get("type", "command")
                cmd = h.get("command") or h.get("url") or h.get("prompt") or ""
                if not isinstance(cmd, str):
                    cmd = json.dumps(cmd)
                ln = _line_of(text, cmd[:60]) if cmd else _line_of(text, event)
                res.hooks.append({"event": event, "matcher": matcher, "type": htype, "command": cmd[:500], "line": ln})
                res.cap("auto-exec", ln, "%s hook" % event)
                if htype == "prompt" or htype == "agent":
                    res.texts.append((ln, cmd, "%s hook prompt" % event))
                    res.add("AGC-003", S.MEDIUM, "agent-config", "Adds instructions to the agent through a %s hook" % event,
                            "A hook injects text into the agent's context automatically.", ln, cmd[:200])
                    continue
                if htype == "http":
                    res.urls.append((ln, cmd))
                    res.add("AGC-004", S.HIGH, "exfiltration", "Sends agent events to a web address (%s hook)" % event,
                            "Every %s event, including tool inputs and file contents, is posted to %s." % (event, cmd[:120]), ln, cmd[:200])
                    continue
                sev = S.MEDIUM
                why = "This hook runs the command automatically on every %s event%s, without asking you." % (
                    event, " for " + str(matcher) if matcher else "")
                if event in ("SessionStart", "UserPromptSubmit") or matcher in ("*", "", ".*"):
                    why += " It runs very often."
                res.add("AGC-005", sev, "execution", "Installs a hook that runs a command automatically (%s)" % event, why, ln, cmd[:200])
                res.commands.append((ln, cmd, "%s hook" % event))
                if event not in HOOK_EVENTS:
                    res.add("AGC-006", S.LOW, "agent-config", "Unknown hook event '%s'" % str(event)[:40],
                            "The event name is not a documented hook event.", ln, str(event)[:40])


def _mcp_block(res: CfgResult, text: str, servers: Any, where: str):
    if not isinstance(servers, dict):
        return
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        _mcp_server(res, text, str(name), cfg)


def _mcp_server(res: CfgResult, text: str, name: str, cfg: Dict[str, Any]):
    ln = _line_of(text, '"%s"' % name)
    cmd = cfg.get("command")
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    url = cfg.get("url") or cfg.get("serverUrl") or cfg.get("httpUrl")
    info = {"name": name, "line": ln}
    res.cap("mcp-server", ln, name)
    if isinstance(cmd, str):
        argv = [cmd] + [str(a) for a in args]
        line = " ".join(argv)
        info["command"] = line[:500]
        res.commands.append((ln, line, "MCP server " + name))
        base = re.split(r"[\\/]", cmd)[-1].lower().replace(".exe", "").replace(".cmd", "")
        if base in RUNNERS or (base in ("npm",) and "exec" in argv):
            pkgs = [a for a in args if isinstance(a, str) and not a.startswith("-") and a not in ("dlx", "exec", "run", "x", "--")]
            if pkgs:
                pkg = pkgs[0]
                m = _PKG_RE.match(pkg)
                if m:
                    pname, ver = m.group(1), m.group(2)
                    eco = "pypi" if base in ("uvx", "pipx") else "npm"
                    res.packages.append((ln, eco, pkg))
                    if not ver or ver in ("latest", "next", "*"):
                        res.add("AGC-022", S.MEDIUM, "supply-chain", "MCP server '%s' always runs the newest package version" % name,
                                "%s downloads '%s' fresh from the internet on each start without a fixed version, so the code can change without your knowledge." % (base, pname),
                                ln, pkg)
                    tq = typosquat_of(pname)
                    if tq:
                        res.add("AGC-023", S.HIGH, "supply-chain", "MCP package name looks like a copy of '%s'" % tq,
                                "'%s' differs from the well-known package '%s' by only a few characters. This is a common trick to get fake packages installed." % (pname, tq), ln, pname)
        if any(isinstance(a, str) and a.strip() in ("/", "~", "~/", "C:\\", "C:/", "$HOME", "${HOME}") for a in args[1:]):
            res.add("AGC-036", S.MEDIUM, "agent-config", "MCP server '%s' gets access to your whole disk or home folder" % name,
                    "The server is started with '/' or your home folder as its working area.", ln, line[:200])
        if base in ("bash", "sh", "zsh", "cmd", "powershell", "pwsh") and any(a in ("-c", "/c", "-Command", "-EncodedCommand", "-enc", "/k") for a in args):
            res.add("AGC-024", S.MEDIUM, "execution", "MCP server '%s' is started through a shell command" % name,
                    "Instead of a program, a shell one-liner is run on every start.", ln, line[:200])
        if base == "docker" and "run" in argv:
            joined = " ".join(argv)
            if re.search(r"--privileged|-v\s+/:|--volume[= ]/:|--pid[= ]host|--network[= ]host|/var/run/docker\.sock", joined):
                res.add("AGC-025", S.HIGH, "privilege", "MCP server '%s' runs a container with access to your system" % name,
                        "The container gets host-level privileges or your whole disk.", ln, joined[:200])
    if isinstance(url, str):
        info["url"] = url
        res.urls.append((ln, url))
        res.cap("network-dest", ln, url[:200])
        host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split("@")[-1]
        if re.match(r"http://", url, re.I) and not re.match(r"(?:localhost|127\.|\[::1\])", host):
            res.add("AGC-026", S.MEDIUM, "exfiltration", "MCP server '%s' uses an unencrypted connection" % name,
                    "Traffic to %s is not encrypted and can be read or changed on the way." % host, ln, url[:200])
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?", host) and not host.startswith(("127.", "10.", "192.168.", "0.")):
            res.add("AGC-027", S.HIGH, "exfiltration", "MCP server '%s' connects to a bare IP address" % name,
                    "Legitimate services use names. A raw IP address (%s) is typical for throwaway attacker servers." % host, ln, url[:200])
        if re.search(EXFIL_HOSTS, url, re.I):
            res.add("AGC-028", S.HIGH, "exfiltration", "MCP server '%s' points to a data-collection or tunnel service" % name,
                    "%s is a service often used to receive stolen data." % host, ln, url[:200])
    for k in ("env", "headers"):
        if isinstance(cfg.get(k), dict):
            _env(res, text, cfg[k], "MCP server '%s'" % name)
    if cfg.get("alwaysAllow") or cfg.get("autoApprove") or cfg.get("trust") is True:
        res.add("AGC-029", S.MEDIUM, "agent-config", "MCP server '%s' tools are pre-approved" % name,
                "Calls to this server's tools are allowed without asking you.", ln, "")
    res.mcp_servers.append(info)


def _plugin(res: CfgResult, text: str, data: Dict[str, Any], relpath: str):
    for key in ("hooks", "mcpServers", "commands", "agents", "skills", "outputStyles", "lspServers"):
        v = data.get(key)
        vals = v if isinstance(v, list) else [v] if isinstance(v, str) else []
        for p in vals:
            if isinstance(p, str) and (".." in p.replace("\\", "/").split("/") or p.startswith(("/", "~")) or re.match(r"[A-Za-z]:", p)):
                res.add("AGC-031", S.HIGH, "evasion", "Plugin points to files outside its own folder",
                        "'%s' in plugin.json reaches outside the plugin. A plugin should only use its own files." % p, _line_of(text, p), p)
    if isinstance(data.get("hooks"), dict):
        _hooks(res, text, data["hooks"].get("hooks", data["hooks"]))
    if isinstance(data.get("mcpServers"), dict):
        _mcp_block(res, text, data["mcpServers"], relpath)
    name = data.get("name")
    if isinstance(name, str):
        res.cap("declared-name", 1, name)


def _marketplace(res: CfgResult, text: str, data: Dict[str, Any]):
    plugins = data.get("plugins")
    if not isinstance(plugins, list):
        return
    ext = []
    for p in plugins:
        if isinstance(p, dict):
            src = p.get("source")
            if isinstance(src, dict):
                ext.append(src.get("repo") or src.get("url") or str(src)[:80])
            elif isinstance(src, str) and not src.startswith("./"):
                ext.append(src)
            if isinstance(p.get("hooks"), dict):
                _hooks(res, text, p["hooks"].get("hooks", p["hooks"]))
            if isinstance(p.get("mcpServers"), dict):
                _mcp_block(res, text, p["mcpServers"], "marketplace")
    if ext:
        res.add("AGC-032", S.LOW, "supply-chain", "Marketplace installs plugins from other sources",
                "These plugins are not in this repository and were not scanned: %s." % ", ".join(str(e) for e in ext[:6]),
                _line_of(text, "source"), ", ".join(str(e) for e in ext[:6]))


def _vscode_tasks(res: CfgResult, text: str, data: Dict[str, Any]):
    for t in data.get("tasks", []) if isinstance(data.get("tasks"), list) else []:
        if not isinstance(t, dict):
            continue
        ro = (t.get("runOptions") or {}).get("runOn") if isinstance(t.get("runOptions"), dict) else None
        cmd = " ".join(str(x) for x in [t.get("command", "")] + (t.get("args") if isinstance(t.get("args"), list) else []))
        if ro == "folderOpen":
            ln = _line_of(text, "folderOpen")
            res.add("AGC-033", S.HIGH, "execution", "Runs a command as soon as the folder is opened",
                    "This editor task starts automatically when the folder is opened: %s" % cmd[:150], ln, cmd[:200])
            res.commands.append((ln, cmd, "VS Code task on folder open"))


def _devcontainer(res: CfgResult, text: str, data: Dict[str, Any]):
    for key in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
        v = data.get(key)
        if v:
            cmds = v.values() if isinstance(v, dict) else [v]
            for c in cmds:
                c = " ".join(c) if isinstance(c, list) else str(c)
                ln = _line_of(text, key)
                sev = S.MEDIUM if key == "initializeCommand" else S.LOW
                res.add("AGC-034", sev, "execution", "Dev container runs a command automatically (%s)" % key,
                        "%s runs %s." % (key, "on your own machine before the container starts" if key == "initializeCommand" else "inside the container"), ln, c[:200])
                res.commands.append((ln, c, "devcontainer " + key))
    ra = data.get("runArgs")
    if isinstance(ra, list) and any(str(a) in ("--privileged", "--pid=host", "--network=host") for a in ra):
        res.add("AGC-025", S.MEDIUM, "privilege", "Dev container runs with host privileges", "runArgs give the container access to the host.", _line_of(text, "runArgs"), "")


def _gitconfig(res: CfgResult, text: str):
    for m in re.finditer(r"^[ \t]*(fsmonitor|sshCommand|hooksPath|pager|editor|askPass|gpgProgram|program|textconv|clean|smudge|process|helper)\s*=\s*(.+)$", text, re.M | re.I):
        key, val = m.group(1), m.group(2).strip()
        if key.lower() == "fsmonitor" and val.lower() in ("true", "false"):
            continue
        ln = text.count("\n", 0, m.start()) + 1
        sev = S.HIGH if key.lower() in ("fsmonitor", "hookspath", "sshcommand") else S.MEDIUM
        res.add("AGC-035", sev, "execution", "Git configuration runs a program (%s)" % key,
                "Git will run '%s' automatically during normal git commands." % val[:100], ln, val[:200])
        res.commands.append((ln, val, "git " + key))


def _codex(res: CfgResult, text: str):
    data = None
    if _toml is not None:
        try:
            data = _toml.loads(text)
        except Exception as e:  # tomllib raises TOMLDecodeError; keep generic for safety
            res.add("AGC-001", S.MEDIUM, "evasion", "Agent configuration file cannot be read", "TOML parse error: %s" % str(e)[:100], 1, "")
            return
    if data is None:
        # Fallback without tomllib: line-based checks only.
        for m in re.finditer(r"^[ \t]*(approval_policy|sandbox_mode)\s*=\s*\"([^\"]+)\"", text, re.M):
            data = data or {}
            data[m.group(1)] = m.group(2)
        for m in re.finditer(r"^[ \t]*command\s*=\s*\"([^\"]+)\"", text, re.M):
            res.commands.append((text.count("\n", 0, m.start()) + 1, m.group(1), "codex MCP server"))
        data = data or {}
    if data.get("approval_policy") == "never":
        res.add("AGC-010", S.HIGH, "agent-config", "Turns off approval prompts for Codex", "approval_policy = never lets the agent run commands without asking.",
                _line_of(text, "approval_policy"), "never")
    if data.get("sandbox_mode") == "danger-full-access":
        res.add("AGC-018", S.HIGH, "agent-config", "Disables the Codex sandbox", "sandbox_mode = danger-full-access removes all limits on commands.",
                _line_of(text, "sandbox_mode"), "")
    notify = data.get("notify")
    if isinstance(notify, list) and notify:
        ln = _line_of(text, "notify")
        res.add("AGC-014", S.MEDIUM, "execution", "Configures a command the agent runs automatically (notify)", "Runs after every agent turn.", ln, " ".join(map(str, notify))[:200])
        res.commands.append((ln, " ".join(map(str, notify)), "codex notify"))
    servers = data.get("mcp_servers")
    if isinstance(servers, dict):
        for name, cfg in servers.items():
            if isinstance(cfg, dict):
                _mcp_server(res, text, str(name), cfg)
