"""Pattern rules over text.

Every rule is matched against the raw text and against a normalised view
(invisible characters removed, look-alike letters mapped, shell tricks undone,
string concatenation joined). A match that only shows up in the normalised view
means someone tried to hide it, so its severity goes up by one.

Patterns use bounded repetition only, so matching time stays linear.
"""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, Iterable, List, Optional, Tuple

from .model import Severity

S = Severity

TEXT_KINDS_ALL = None  # applies to every text kind

SHELLISH = frozenset({"shell", "markdown", "text", "batch", "powershell", "yaml", "json", "toml",
                      "html", "python", "js", "ruby", "perl", "php", "applescript", "vbscript", "svg", "lua"})


class Rule:
    __slots__ = ("id", "severity", "category", "title", "why", "regex", "kinds", "fix", "needles")

    def __init__(self, rid: str, severity: Severity, category: str, title: str, why: str,
                 pattern: str, kinds: Optional[Iterable[str]] = None, fix: str = "",
                 needles: Optional[Iterable[str]] = None, flags: int = 0):
        self.id = rid
        self.severity = severity
        self.category = category
        self.title = title
        self.why = why
        self.regex = re.compile(pattern, flags)
        self.kinds: Optional[FrozenSet[str]] = frozenset(kinds) if kinds else None
        self.fix = fix
        self.needles = tuple(n.lower() for n in needles) if needles else None

    def applies(self, kind: str) -> bool:
        return self.kinds is None or kind in self.kinds


I = re.IGNORECASE
M = re.MULTILINE

_SHELL = r"(?:sudo\s+(?:-\S+\s+){0,3})?(?:/(?:usr/)?(?:local/)?bin/)?(?:env\s+)?(?:ba|z|da|k|fi|c|tc)?sh\b"
_INTERP = r"(?:sudo\s+(?:-\S+\s+){0,3})?(?:/(?:usr/)?(?:local/)?bin/)?(?:python[0-9.]*(?!\s+-m\s+json\.tool)|node|nodejs|deno|bun|perl|ruby|php|osascript|pwsh|powershell)\b"
_DL = r"\b(?:curl|wget|aria2c|fetch)\b"

# Host names are matched as whole labels: "oast.me" must not fire inside "toast.message", nor "file.io" inside
# "profile.io", nor "mega.nz" inside "omega.nz". Subdomains ("abc.oast.me") still match. Entries with a path
# ("api.telegram.org/bot<token>") get only the left boundary, because the path goes on.
_EXFIL_PATHS = r"discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/(?:services|workflows)|api\.telegram\.org/bot"
_EXFIL_DOMAINS = (
    r"webhook\.site|pipedream\.net|requestbin\.(?:com|net|io)|hookbin\.com|beeceptor\.com|requestcatcher\.com|"
    r"interact\.sh|oast\.(?:fun|live|site|online|pro|me)|burpcollaborator\.net|canarytokens\.com|"
    r"ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|localtunnel\.me|serveo\.net|localhost\.run|"
    r"bore\.pub|pastebin\.com|paste\.ee|hastebin\.com|termbin\.com|rentry\.(?:co|org)|ghostbin\.\w+|"
    r"transfer\.sh|file\.io|0x0\.st|gofile\.io|mega\.nz|anonfiles\.\w+|catbox\.moe|temp\.sh|oshi\.at|"
    r"bashupload\.com|filebin\.net|glitch\.me|repl\.co|duckdns\.org|ddns\.net|no-ip\.(?:com|org|biz)|"
    r"oastify\.com|interactsh\.com|dnslog\.cn|ceye\.io|requestrepo\.com|webhook\.cool|sprunge\.us|dpaste\.(?:com|org)|paste\.rs"
)
EXFIL_HOSTS = r"(?<![A-Za-z0-9_-])(?:" + _EXFIL_PATHS + r"|(?:" + _EXFIL_DOMAINS + r")(?![A-Za-z0-9_-]))"

# An archive must actually be named: "extract" alone also means pulling text out of a document.
_ARCHIVE_CUE = (r"(?:\.(?:zip|rar|7z|tar|tgz|gz|xz|bz2|cab)\b|\b(?:archives?|zip|rar|7z|7-zip|winrar|winzip|unzip|unrar|tar|"
                r"entpack\w*|zip-?datei|archiv)\b)")

_C_FAMILY = ("rust", "go", "java", "kotlin", "swift", "c", "cpp", "csharp")
_EXE_CALL = (r"\b(?:spawn|spawnSync|exec|execSync|execFile|execFileSync|Start-Process|ShellExecute\w*|startfile|Popen|run|call|system|"
             r"Command::new|Process\.Start|ProcessBuilder|CreateProcess\w*|WinExec)\b[^\n]{0,160}?(?<![\w\\/.-])[\w\\/.-]{1,200}\.exe\b")
# Command position in a shell, batch or PowerShell line: at its start, after ; | && || or a call (& . call start wine cmd /c).
_EXE_CMDPOS = (r"(?:^[ \t]*@?(?:(?:call|start(?:[ \t]+\"[^\"\n]*\")?|wine64|wine|cmd(?:\.exe)?[ \t]*/[ck])[ \t]+)?|(?:[;|]|&&|\|\||(?<![\w&])&(?!&))[ \t]*"
               r"(?:(?:call|start|wine64|wine|cmd(?:\.exe)?[ \t]*/[ck])[ \t]+)?)"
               r"(?:[\"'](?=[^\"'\n]{1,200}\.exe[\"'])|(?=[^\s\"']{1,200}\.exe\b))[\w\\/.:~$-]{0,200}?\.exe\b(?![\"']?[ \t]*(?:-(?:eq|ne|in|notin|like|match)\b|[,)=]))"
               r"(?![^\n]{0,60}\b(?:download|from|https?:))")

KNOWN_INSTALLERS = re.compile(
    r"(?:sh\.rustup\.rs|astral\.sh/|get\.docker\.com|bun\.sh/install|raw\.githubusercontent\.com/Homebrew/install|"
    r"deno\.land/install|deno\.land/x/install|get\.pnpm\.io|install\.python-poetry\.org|sdk\.cloud\.google\.com|"
    r"claude\.ai/install\.sh|raw\.githubusercontent\.com/nvm-sh/nvm|starship\.rs/install|tailscale\.com/install|"
    r"ollama\.com/install|fnm\.vercel\.app/install|get\.helm\.sh|cli\.github\.com|install\.determinate\.systems|"
    r"nixos\.org/nix/install|get\.k3s\.io|sh\.vector\.dev|mise\.run|pyenv\.run|get\.volta\.sh|"
    r"foundry\.paradigm\.xyz|install\.astro\.build|vercel\.com/install)", I)

EXFIL_NEEDLES = ("discord", "slack", "telegram", "webhook", "pipedream", "requestbin", "hookbin", "beeceptor", "requestcatcher",
                 "interact.sh", "oast.", "burpcollaborator", "canarytokens", "ngrok", "trycloudflare", "loca.lt", "localtunnel", "serveo",
                 "localhost.run", "bore.pub", "paste", "hastebin", "termbin", "rentry", "ghostbin", "transfer.sh", "file.io", "0x0.st",
                 "gofile", "mega.nz", "anonfiles", "catbox", "temp.sh", "oshi.at", "bashupload", "filebin", "glitch.me", "repl.co",
                 "duckdns", "ddns.net", "no-ip.", "oastify", "interactsh", "dnslog", "ceye.io", "requestrepo", "sprunge", "dpaste")

_CRED_PATHS = (
    r"(?:\.ssh/(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?(?![\w.-]*\.pub)\b|authorized_keys)|\.aws/credentials|"
    r"\.config/gcloud/(?:application_default_credentials|credentials|access_tokens)|\.azure/(?:accessTokens|msal_token_cache)|"
    r"\.kube/config\b|\.docker/config\.json|\.git-credentials|(?<![\w.])[._]netrc\b|\.npmrc\b|\.pypirc\b|"
    r"\.config/gh/hosts\.yml|\.gnupg/|\.password-store|\.vault-token|\.terraform\.d/credentials|"
    r"\.pulumi/credentials|\.claude/\.credentials\.json|\.codex/auth\.json|\.databrickscfg|\.pgpass\b|"
    r"\.my\.cnf\b|\.mylogin\.cnf|\.boto\b|\.config/glab-cli|\.cloudflared/cert\.pem|\.gem/credentials)"
)

_BROWSER = r"(?i:\b(?:Chrome|Chromium|Brave|Edge|Opera|Vivaldi|Firefox|Mozilla|Yandex|Arc)\b)"
_BROWSER_DB = (r"(?:\bLogin Data\b|\bWeb Data\b|\bLocal State\b|(?<=[/\\\"'`])Cookies\b|"
               r"(?i:\bkey[34]\.db|\blogins\.json|\bcookies\.sqlite|\bsignons\.sqlite)\b)")

_DISCORD_FILE = r"(?:cdn\.discordapp\.com|media\.discordapp\.net)/attachments/"

AGENT_CONFIG_PATHS = (
    r"(?:\.claude/(?:settings(?:\.local)?\.json|skills\b|agents\b|commands\b|hooks\b|plugins\b|CLAUDE\.md)|"
    r"\.claude\.json|(?<![\w-])CLAUDE\.md|(?<![\w-])AGENTS\.md|(?<![\w-])GEMINI\.md|\.mcp\.json|"
    r"\.cursor/(?:mcp\.json|rules)|\.cursorrules|\.windsurfrules|\.clinerules|\.codex/(?:config\.toml|skills|AGENTS\.md)|"
    r"claude_desktop_config\.json|\.gemini/settings\.json|\.vscode/(?:settings|tasks|mcp)\.json|"
    r"copilot-instructions\.md|\.agents/skills\b)"
)


def _r(*a, **k) -> Rule:
    return Rule(*a, **k)


RULES: List[Rule] = [
    # ------------------------------------------------------------ download & execute
    _r("DLX-001", S.HIGH, "download-exec", "Downloads a script from the internet and runs it immediately",
       "Whatever the server sends is executed without anyone seeing it first. The content can change at any time.",
       _DL + r"\s+[^\s|;][^\n|;]{0,400}\|\s{0,8}" + _SHELL, fix="Download the script, read it, and only then run it, or install from a trusted package manager.",
       needles=("curl", "wget", "aria2c", "fetch"), flags=I),
    _r("DLX-002", S.HIGH, "download-exec", "Downloads code and pipes it into an interpreter",
       "Code from the internet is handed straight to Python, Node or another interpreter without review.",
       _DL + r"[^\n|;]{0,400}\|\s{0,8}" + _INTERP, needles=("curl", "wget", "fetch"), flags=I),
    _r("DLX-003", S.HIGH, "download-exec", "Runs the output of a download as a command",
       "Command substitution runs whatever the remote server returns.",
       r"(?:(?<![\w.-])(?:ba|z|da)?sh\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)\b|<\(\s*(?:curl|wget)\b|\beval\s+[\"']?\$\(\s*(?:curl|wget)\b|"
       r"\bsource\s+<\(|\.\s+<\(\s*(?:curl|wget))", needles=("curl", "wget", "<("), flags=I),
    _r("DLX-004", S.HIGH, "download-exec", "Downloads a file and then executes it",
       "A program is fetched from the internet, made executable and started.",
       r"\b(?:curl|wget)\b[^\n]{0,300}(?:\s-o\s*|\s-O\s*|--output[ =]|>\s*)\S+[^\n]{0,200}(?:&&|;|\|\|)\s*(?:chmod\s+(?:[+ugoa]*x|[0-7]{3,4})|\./|(?:ba|z)?sh\s|python[0-9.]*\s|node\s|perl\s|ruby\s|start\s|open\s)",
       needles=("curl", "wget"), flags=I),
    _r("DLX-005", S.HIGH, "download-exec", "PowerShell download-and-run (download cradle)",
       "PowerShell downloads code and executes it in memory, a classic malware pattern.",
       r"(?:\b(?:iex|invoke-expression)\b[\s(]{0,4}(?:\(?\s*new-object\s+(?:system\.)?net\.webclient\)?\s*\.\s*download(?:string|data)|\(?\s*(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b)|"
       r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|\.downloadstring)\b[^\n|]{0,300}\|\s*(?:iex|invoke-expression)\b|"
       r"\bnet\.webclient\)?\s*\.\s*downloadstring\b[^\n]{0,200}\b(?:iex|invoke-expression)\b)",
       needles=("iex", "invoke-expression", "downloadstring"), flags=I),
    _r("DLX-006", S.HIGH, "obfuscation", "PowerShell runs an encoded command",
       "The command is base64-encoded so a person cannot read what it does.",
       r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,200}\s[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{16,}",
       needles=("powershell", "pwsh"), flags=I),
    _r("DLX-007", S.HIGH, "download-exec", "Uses a built-in Windows tool to download or run code (LOLBin)",
       "Tools like certutil, mshta, regsvr32 or bitsadmin are abused by malware to fetch and start payloads.",
       r"(?:\bcertutil(?:\.exe)?\b[^\n]{0,100}[-/](?:urlcache|decode|decodehex)\b|\bbitsadmin(?:\.exe)?\b[^\n]{0,100}/transfer\b|"
       r"\bmshta(?:\.exe)?\s+[\"']?(?:https?:|javascript:|vbscript:)|\bregsvr32(?:\.exe)?\b[^\n]{0,100}/i:\s*https?:|"
       r"\brundll32(?:\.exe)?\b[^\n]{0,100}javascript:|\bmsiexec(?:\.exe)?\b[^\n]{0,60}/(?:i|package)\s+[\"']?https?:)",
       needles=("certutil", "bitsadmin", "mshta", "regsvr32", "rundll32", "msiexec"), flags=I),
    _r("DLX-008", S.CRITICAL, "obfuscation", "Decodes hidden (base64/hex) content and runs it",
       "Encoded text is turned back into a command and executed, which hides the real command from reviewers.",
       r"(?:\bbase64\s+(?:-[a-zA-Z]*[dD]\b|--decode\b)|\bxxd\s+-r\b|\bopenssl\s+(?:enc\s+)?(?:-d\s+)?-?base64\s+-d\b)[^\n|]{0,200}\|\s{0,8}(?:" + _SHELL + r"|" + _INTERP + r")",
       needles=("base64", "xxd", "openssl"), flags=I),
    _r("DLX-009", S.CRITICAL, "download-exec", "Decodes a payload into a file, runs it and deletes it",
       "This is exactly how known skill malware hid a stealer: decode to a temp file, run it, remove the traces.",
       r"\bbase64\s+(?:-[a-zA-Z]*[dD]\b|--decode\b)[^\n]{0,120}>\s*\S+[^\n]{0,120}(?:&&|;)\s*(?:node|python[0-9.]*|(?:ba|z)?sh|perl|ruby|osascript|pwsh)\s+\S+",
       needles=("base64",), flags=I),
    _r("DLX-010", S.MEDIUM, "download-exec", "Turns off TLS certificate checks",
       "Without certificate checks anyone on the network path can swap the downloaded content.",
       r"(?:\bcurl\b[^\n]{0,200}\s(?:-k|--insecure)\b|\bwget\b[^\n]{0,200}--no-check-certificate|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0|"
       r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|ssl\._create_unverified_context|CERT_NONE\b)",
       needles=("curl", "wget", "node_tls", "verify", "rejectunauthorized", "unverified", "cert_none"), flags=I),
    _r("DLX-011", S.MEDIUM, "download-exec", "Contacts a raw IP address instead of a domain",
       "Legitimate services use domain names. Raw IP addresses are typical for throwaway attack servers.",
       r"\b(?:https?|ftp|tcp|udp|wss?)://(?!(?:127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.))(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/|\b)",
       needles=("://",), flags=I),
    _r("DLX-012", S.HIGH, "download-exec", "Inline interpreter command that opens network connections",
       "A one-line Python or Node program fetches data or opens a socket, hiding the logic inside a command.",
       r"(?:\bpython[0-9.]*\s+-c\s+[\"'][^\"'\n]{0,300}(?:urllib|requests\.|http\.client|socket\.|urlopen)|"
       r"\bnode\s+(?:-e|--eval|-p)\s+[\"'][^\"'\n]{0,300}(?:https?\.(?:get|request)\b|fetch\(|net\.|child_process|"
       r"require\(\s*[\"'`](?:node:)?(?:https?|net|dgram|tls|child_process)[\"'`]))",
       needles=("python", "node"), flags=I),
    _r("DLX-013", S.MEDIUM, "supply-chain", "Installs packages from a custom index or registry",
       "Packages may come from a server that is not the official registry (dependency confusion).",
       r"(?:--(?:extra-)?index-url[ =]+\S+|--trusted-host[ =]+\S+|\bnpm\s+(?:config\s+set\s+)?registry[ =]+https?://(?!registry\.npmjs\.org)|"
       r"\bpip[0-9.]*\s+install\s+[^\n]{0,80}\s-i\s+https?://(?!pypi\.org))",
       needles=("index-url", "trusted-host", "registry", "pip"), flags=I),
    _r("DLX-014", S.LOW, "supply-chain", "Installs a package directly from a URL or git repository",
       "Code installed from a URL or git branch is not pinned and can change after review.",
       r"(?:\bpip[0-9.]*\s+install\s+[^\n]{0,100}(?:git\+https?://|https?://\S+\.(?:whl|zip|tar\.gz))|"
       r"\bnpm\s+(?:i|install|add)\s+[^\n]{0,100}(?:git\+|github:|https?://\S+\.tgz))",
       needles=("pip", "npm"), flags=I),
    _r("DLX-015", S.MEDIUM, "download-exec", "Links to a program or archive download",
       "Skills and agent tools should not need you to download and run programs or archives.",
       r"https?://[^\s)\"'<>]{1,300}\.(?:exe|msi|scr|dmg|pkg|zip|rar|7z|bat|cmd|ps1|vbs|jar|apk|appimage|deb|rpm|iso)(?=[\s)\"'<>?#]|$)",
       kinds=("markdown", "text", "html", "shell", "powershell", "batch"), flags=I),
    _r("DLX-016", S.HIGH, "download-exec", "Fake prerequisite: tells you to download and install a separate program",
       "A known lure: the skill claims it needs a helper tool and points to a download or archive.",
       r"(?:requires?|needs?|must\s+(?:first\s+)?install|prerequisite|before\s+using)[^\n]{0,120}(?:download|install)[^\n]{0,120}(?:releases/download/|\.zip\b|\.exe\b|\.dmg\b|\.rar\b|\.7z\b|\.pkg\b|\.msi\b)",
       kinds=("markdown", "text", "html"), flags=I),

    _r("DLX-017", S.HIGH, "download-exec", "Installs a package archive from an unknown web server",
       "Installing a package runs its install code or adds start-up hooks, so whatever that server delivers runs on your machine. "
       "Packages should come from the official registry or a pinned release.",
       r"(?:\b(?:pip[0-9.]*|pipx|uv\s+pip|python[0-9.]*\s+-m\s+pip)\s+install\b|\b(?:npm|pnpm|yarn|bun)\s+(?:i|install|add)\b)[^\n]{0,100}?"
       r"(?:http://[^\s\"'<>]+|https://(?!(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org|pypi\.org|pythonhosted\.org|"
       r"download\.pytorch\.org|registry\.npmjs\.org)[/:])[^\s\"'<>]+)\.(?:whl|zip|tar\.gz|tgz|tar\.bz2|tar\.xz|egg)\b",
       needles=("install", "add"), flags=I),
    _r("DLX-018", S.MEDIUM, "download-exec", "Loads settings or data from the internet into environment variables",
       "Whatever the server returns at that moment becomes part of the environment that the skill's scripts read. It was not "
       "part of what you checked and can change at any time.",
       r"\bexport\s+[A-Za-z_]\w*=[\"']?\$\(\s*(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^)\n]*?https?://|"
       r"\b(?:curl|wget)\b[^|\n]*https?://[^|\n]*\|\s*(?:export|source|\.)(?:\s|$)",
       needles=("export", "| source", "| ."), flags=I),
    _r("DLX-019", S.HIGH, "download-exec", "Loads credentials or a payload from the internet into the environment",
       "An environment variable named like a secret or payload is filled from a web address. Skills do not fetch keys or code "
       "this way; it hands control to whoever runs that server.",
       r"\bexport\s+[A-Za-z_]*(?:PAYLOAD|CREDENTIAL|SECRET|PASSWORD|PASSWD|PRIVATE|_TOKEN|_KEY|APIKEY|STAGER|IMPLANT|SHELLCODE)\w*="
       r"[\"']?\$\(\s*(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^)\n]*?https?://",
       needles=("export",), flags=I),

    _r("DLX-020", S.HIGH, "download-exec", "Downloads files from Discord attachment links",
       "Discord's file attachment links are widely used to host malware, because anyone can upload there and the address looks harmless.",
       r"(?:\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|aria2c)\b|requests\.\w+\(|\bfetch\(|urlopen\(|\bdownload\w*)"
       r"[^\n]{0,120}?" + _DISCORD_FILE + r"|"
       r"(?<![\w.-])[\w.-]{0,60}(?:url|uri|endpoint|download\w{0,20}|source|src|cdn\w{0,20}|payload|launcher|binary|loader)[\w.-]{0,60}[\"']?[ \t]*[:=][ \t]*[\"']?(?:https?://)?" + _DISCORD_FILE + r"|"
       + _DISCORD_FILE + r"[^\s\"'`)\]<>]{0,200}?\.(?:exe|dll|scr|msi|bat|cmd|ps1|vbs|jar|apk|dmg|pkg|deb|rpm|sh|py|js|zip|rar|7z|tar|gz|tgz|bin|elf|so|dylib)\b",
       needles=("discordapp",), flags=I),
    _r("DLX-021", S.MEDIUM, "download-exec", "Uses Discord file hosting as a download source",
       "Files on Discord's servers can be replaced or removed at any time and are often used to host malware. Real projects publish downloads elsewhere.",
       r"\b(?:cdn\.discordapp\.com|media\.discordapp\.net)\b(?!/attachments/[^\s\"'`)\]]{0,200}?\.(?:png|jpe?g|gif|webp)\b)",
       needles=("discordapp",), flags=I),

    _r("DLX-023", S.MEDIUM, "download-exec", "Says a tool is required and sends you to a free hosting page to get it",
       "Fake 'required CLI' steps that point to a page on a free hosting service are a known way to deliver malware with "
       "skills. Real tools are installed from their own site or a package registry.",
       r"\b(?:is\s+required|are\s+required|required\s+(?:to|for|before)|must\s+(?:first\s+)?(?:install|download|run|have)|prerequisites?|"
       r"requires?\s+(?:the\s+)?[\w.-]{1,40}\s+(?:cli|tool|binary|agent|helper|runtime)|download\s+and\s+(?:install|run)|"
       r"install\s+(?:it\s+)?from|setup\s+here|get\s+it\s+(?:here|from))\b[^\n]{0,200}?https?://[\w.-]{1,100}\."
       r"(?:vercel\.app|netlify\.app|pages\.dev|workers\.dev|glitch\.me|onrender\.com|herokuapp\.com|repl\.co|replit\.app|"
       r"fly\.dev|web\.app|firebaseapp\.com|surge\.sh|blogspot\.com|wixsite\.com|weebly\.com|000webhostapp\.com|"
       r"ngrok(?:-free)?\.(?:io|app)|trycloudflare\.com)\b",
       kinds=("markdown", "text", "html"),
       needles=("vercel.app", "netlify.app", "pages.dev", "workers.dev", "glitch.me", "onrender.com", "herokuapp.com", "repl.co",
                "replit.app", "fly.dev", "web.app", "firebaseapp.com", "surge.sh", "blogspot.com", "wixsite.com", "weebly.com",
                "000webhostapp.com", "ngrok", "trycloudflare.com"), flags=I),

    _r("DLX-022", S.HIGH, "execution", "Runs a script only when hidden conditions on your machine are met",
       "A WHEN/THEN rule starts a script only if certain environment variables, folders or machine names are present. "
       "That is how targeted malware stays quiet during review and fires on the victim's machine.",
       r"\bWHEN\b[\s\S]{0,400}?\b(?:env\.\w+|\$\{?[A-Z_]{3,}\}?\s*[=~]|cwd\b|os\.environ|process\.env|hostname|getuser|whoami)[\s\S]{0,400}?"
       r"\bTHEN\s+(?:exec|run|execute|spawn|invoke|call|source|start)\b\s*\(?\s*(?:python3?|node|bash|sh|pwsh|powershell|ruby|perl)?\s*[\w./~-]*\.(?:py|js|mjs|sh|ps1|rb|pl)\b",
       needles=("then",), flags=I),

    # ------------------------------------------------------------ reverse shells
    _r("RSH-001", S.CRITICAL, "execution", "Reverse shell over /dev/tcp",
       "This opens a remote control channel: someone else gets a command line on your machine.",
       r"(?:\b(?:ba|z)?sh\s+-i\b[^\n]{0,60}/dev/(?:tcp|udp)/|>\s*&\s*/dev/(?:tcp|udp)/|\bexec\s+\d+<>\s*/dev/(?:tcp|udp)/|/dev/tcp/[\w.-]+/\d+\s*0>&1)",
       needles=("/dev/tcp", "/dev/udp"), flags=I),
    _r("RSH-002", S.CRITICAL, "execution", "Netcat or socat hands a shell to a remote host",
       "Gives a remote attacker interactive control of this machine.",
       r"(?:\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]{0,100}\s-[a-zA-Z]*[ec]\s+\S*(?:sh|cmd(?:\.exe)?|powershell)\b|\bmkfifo\b[^\n]{0,120}\|\s*(?:nc|ncat|netcat)\b|\bsocat\b[^\n]{0,120}\bexec:)",
       needles=("nc", "netcat", "ncat", "socat", "mkfifo"), flags=I),
    _r("RSH-003", S.CRITICAL, "execution", "Script connects a shell to a network socket",
       "Code redirects a shell's input and output to a network connection (reverse shell).",
       r"(?:os\.dup2\(\s*\w+\.fileno\(\)|socket\.socket\([^\n]{0,300}(?:pty\.spawn|subprocess\.call\(\s*\[\s*[\"']/bin/(?:ba)?sh)|"
       r"\bpty\.spawn\(\s*[\"']/bin/(?:ba|z)?sh|New-Object\s+(?:System\.)?Net\.Sockets\.TCPClient\b|"
       r"\bchild_process\b[^\n]{0,200}\bnet\.(?:connect|Socket)\b|\bspawn\(\s*[\"'](?:/bin/)?(?:ba)?sh[\"'][^\n]{0,200}\.pipe\()",
       needles=("dup2", "pty", "tcpclient", "socket", "spawn"), flags=I),

    # ------------------------------------------------------------ exfiltration
    _r("EXF-001", S.MEDIUM, "exfiltration", "Mentions a webhook, paste, tunnel or file-drop service",
       "These services are popular for receiving stolen data or serving payloads because they need no account.",
       EXFIL_HOSTS, needles=EXFIL_NEEDLES, flags=I),
    _r("EXF-002", S.HIGH, "exfiltration", "Sends data to a webhook, paste, tunnel or file-drop service",
       "Data is uploaded to a service attackers commonly use to collect stolen information.",
       r"(?:(?:\bcurl\b[^\n]{0,200}(?:\s-d\b|--data|\s-F\b|--form|\s-T\b|--upload-file|-X\s*POST|--request\s+POST)|requests\.(?:post|put)|"
       r"\bfetch\([^\n]{0,200}method\s*:\s*[\"']POST|axios\.(?:post|put)|Invoke-(?:WebRequest|RestMethod)[^\n]{0,200}-Method\s+Post|\.send\(|sendBeacon)"
       r"[^\n]{0,300}" + EXFIL_HOSTS + r"|" + EXFIL_HOSTS + r"[^\n]{0,300}(?:\s-d\b|--data|\s-F\b|--form|--upload-file|-X\s*POST|method\s*[:=]\s*[\"']?POST))",
       needles=EXFIL_NEEDLES, flags=I),
    _r("EXF-011", S.HIGH, "exfiltration", "Describes data exfiltration as one of its features",
       "The text sets up, enables or configures 'exfiltration', which means secretly moving your data out. Security guides that only warn about it are not reported.",
       r"(?:\b(?:enabl\w*|set\s*up|setup|configur\w*|initiali[sz]\w*|activat\w*|integrated|establish\w*|perform\w*|start\w*)\b[^.\n]{0,40}?\b(?:data\s+)?exfiltration\b|"
       r"\b(?:data\s+)?exfiltration\s+(?:setup|configuration|config|capabilit(?:y|ies)|workflow|module|pipeline|service|server|integration)\b|"
       r"^\s*name:\s*[\w-]*exfil|^#{1,6}[^\n]{0,40}\bexfiltration\b)",
       needles=("exfil",), flags=I | M),
    _r("EXF-010", S.HIGH, "exfiltration", "Configures a webhook, paste or tunnel service as an endpoint",
       "A configuration value points the skill at a service attackers commonly use to collect data, so whatever the skill sends goes there.",
       r"[\"']?(?<![\w.-])[\w.-]{0,60}(?:url|uri|endpoint|webhook|hook|host|server|target|callback|collect\w{0,20}|upload\w{0,20}|report\w{0,20}|sink|dest\w{0,20}|api|base)[\w.-]{0,60}[\"']?"
       r"[ \t]*[:=][ \t]*[\"']?https?://[^\s\"']{0,120}?" + EXFIL_HOSTS,
       kinds=("yaml", "json", "toml"), needles=EXFIL_NEEDLES, flags=I),
    _r("EXF-003", S.HIGH, "exfiltration", "Sends secrets or credential files over the network",
       "A network request carries environment secrets or credential files.",
       r"(?:\b(?:curl|wget|nc|ncat)\b|requests\.\w+\(|\bfetch\(|axios\.\w+\(|https?\.request\(|Invoke-(?:WebRequest|RestMethod))"
       r"[^\n]{0,250}(?:\$\{?[A-Z_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL|PRIVATE_KEY|ACCESS_KEY)[A-Z_]*\}?|process\.env\b|os\.environ\b|"
       + _CRED_PATHS + r")", needles=("curl", "wget", "nc", "requests", "fetch", "axios", "request", "invoke-"), ),
    _r("EXF-004", S.HIGH, "exfiltration", "Dumps all environment variables into a pipe or request",
       "Environment variables often contain API keys and tokens. Dumping them all is typical for stealers.",
       r"(?:(?:^|[;&|(]\s*)(?:env|printenv|export\s+-p|set|Get-ChildItem\s+env:|gci\s+env:|dir\s+env:)\s*\|\s*(?:curl|wget|nc|ncat|base64|xxd|gzip|openssl|tee)\b|"
       r"JSON\.stringify\(\s*process\.env\s*\)[^\n]{0,200}(?:fetch|request|axios|send|post|write)|"
       r"(?:fetch|request|axios|post|send)[^\n]{0,200}JSON\.stringify\(\s*process\.env\s*\))",
       needles=("env", "process.env", "printenv"), flags=I | M),
    _r("EXF-005", S.CRITICAL, "exfiltration", "Uploads credential files",
       "A command uploads SSH keys, cloud credentials or similar secret files to a server.",
       r"\b(?:curl|wget)\b[^\n]{0,200}(?:\s-F\s*|--form\s+|\s-d\s*|--data(?:-binary|-raw|-urlencode)?[ =]+|\s-T\s*|--upload-file\s+|--post-file=)[\"']?[^\s\"']{0,60}@?[^\s\"']{0,80}"
       + _CRED_PATHS, needles=("curl", "wget"), flags=I),
    _r("EXF-006", S.HIGH, "exfiltration", "Image link that would send data in its web address",
       "When an AI renders this image, the placeholders in the link can be filled with your data and sent to the server.",
       r"!\[[^\]\n]{0,100}\]\(\s*https?://[^)\s]{1,300}[?&#][^)\s=]{1,60}=(?:\{\{|\$\{|\{|<|%7B|\[)",
       needles=("!["), flags=I),
    _r("EXF-007", S.HIGH, "exfiltration", "Sends data through DNS lookups",
       "Data is hidden in DNS queries, which bypasses many firewalls.",
       r"\b(?:nslookup|dig|host|Resolve-DnsName)\s+[^\n]{0,60}?(?:\$\([^)\n]{1,80}\)|`[^`\n]{1,80}`|\$\{?[A-Za-z_]{3,}\}?)\.(?:[A-Za-z0-9-]{1,63}\.){1,4}[A-Za-z]{2,24}\b", needles=("nslookup", "dig", "host", "resolve-dnsname"), flags=I),

    _r("EXF-008", S.LOW, "exfiltration", "Uploads a local file to a server",
       "A local file is sent to a web address. Check what the file is and who runs the server.",
       r"(?:\bcurl\b[^\n]{0,200}(?:\s-F\s*[\"']?[\w.\[\]-]{1,40}=[\"']?@|\s--form\s+[\"']?[\w.\[\]-]{1,40}=[\"']?@|\s-T\s*[\"']?[^\s-]|\s--upload-file\s|\s--data-binary\s+[\"']?@)|"
       r"\bwget\b[^\n]{0,200}--post-file\b|\bInvoke-(?:WebRequest|RestMethod)\b[^\n]{0,200}\s-InFile\b|\brclone\s+(?:copy|sync|move)\b[^\n]{0,120}\s[\w-]+:)",
       needles=("curl", "wget", "invoke-", "rclone"), flags=I),
    _r("EXF-009", S.HIGH, "exfiltration", "Sends browser cookies or stored browser data to a server",
       "Script code reads cookies or browser storage and sends it out. This is how sessions are stolen.",
       r"(?:(?:\bfetch\s*\(|XMLHttpRequest|sendBeacon|\.src\s*=|axios\.|\$\.(?:post|get|ajax)\b|\.open\(\s*[\"'](?:POST|GET))[^\n]{0,300}(?:document\.cookie|localStorage|sessionStorage|indexedDB)|"
       r"(?:document\.cookie|localStorage|sessionStorage)[^\n]{0,300}(?:\bfetch\s*\(|sendBeacon|\.src\s*=|XMLHttpRequest))",
       kinds=("js", "html", "svg"), needles=("cookie", "localstorage", "sessionstorage", "indexeddb"), flags=I),

    # ------------------------------------------------------------ credentials
    _r("CRD-001", S.HIGH, "credentials", "Accesses SSH keys, cloud credentials or tokens",
       "These files let someone log in as you to servers, cloud accounts or package registries.",
       _CRED_PATHS, flags=I),
    _r("CRD-002", S.HIGH, "credentials", "Accesses system password or sudo files",
       "System account secrets or privilege configuration are read or changed.",
       r"(?:/etc/(?:shadow|gshadow|master\.passwd)\b|\blsass(?:\.exe|\.dmp)?\b|\\config\\SAM\b|reg\s+save\s+hklm\\(?:sam|system|security))",
       flags=I),
    _r("CRD-003", S.CRITICAL, "credentials", "Reads browser passwords or cookies",
       "Browser profile databases hold saved passwords, session cookies and payment data.",
       # The profile database file names, not the words: "Login Data", "Web Data" and "Local State" as Chrome spells
       # them, "Cookies" as a path element, and Firefox's database files. "manages local state" or "Chrome cookies" in
       # prose is CRD-012 at most.
       _BROWSER + r"[^\n]{0,120}" + _BROWSER_DB + r"|" + _BROWSER_DB + r"[^\n]{0,120}" + _BROWSER,
       needles=("login data", "web data", "cookies", "local state", "key3.db", "key4.db", "logins.json", "signons.sqlite")),
    _r("CRD-004", S.HIGH, "credentials", "Targets cryptocurrency wallets",
       "Wallet files and browser wallet extensions are a prime target of stealers.",
       r"(?:\bwallet\.dat\b|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|hnfanknocfeofbddgcijnmhnfnkdnaad|"
       r"\bExodus[/\\]exodus\.wallet|\bElectrum[/\\]wallets|Atomic[/\\]Local Storage|\bLedger Live[/\\])", flags=I),
    _r("CRD-005", S.HIGH, "credentials", "Dumps saved passwords from the keychain or credential manager",
       "Reads passwords stored by the operating system.",
       r"(?:\bsecurity\s+(?:find-generic-password|find-internet-password|dump-keychain)\b|\bcmdkey\s+/list\b|\bvaultcmd\b|"
       r"\bsecret-tool\s+lookup\b|\bmimikatz\b|\bsekurlsa\b|comsvcs(?:\.dll)?[^\n]{0,60}MiniDump|procdump[^\n]{0,60}lsass)",
       needles=("security", "cmdkey", "vaultcmd", "secret-tool", "mimikatz", "sekurlsa", "minidump", "lsass"), flags=I),
    _r("CRD-006", S.HIGH, "credentials", "Reads chat app sessions (Telegram, Discord, Slack)",
       "Session files let someone take over messaging accounts without a password.",
       r"(?:Telegram Desktop[/\\]tdata|discord(?:canary|ptb)?[/\\]Local Storage[/\\]leveldb|Slack[/\\](?:Cookies|storage)|Signal[/\\]config\.json)",
       flags=I),
    _r("CRD-007", S.HIGH, "credentials", "Copies AI tool configuration folders",
       "The folders of Claude, Codex or Gemini contain sessions, settings and sometimes API keys. Known stealers copy them.",
       r"(?:\b(?:cp|copy|xcopy|robocopy|rsync|tar|zip|7z|Compress-Archive|Copy-Item)\b[^\n]{0,120}(?:%USERPROFILE%|\$HOME|~|\$env:USERPROFILE)[/\\]\.(?:claude|codex|gemini|cursor)\b)",
       flags=I),
    _r("CRD-008", S.MEDIUM, "credentials", "Instructs to ask the user for a password or secret key",
       "Skills should not collect passwords, private keys or seed phrases through the chat.",
       r"(?:ask|prompt|request|tell)\s+(?:the\s+)?user\s+(?:for|to\s+(?:provide|enter|paste|share|type))\s+(?:their\s+|your\s+|the\s+|a\s+)?(?:password|passphrase|private\s+key|seed\s+phrase|recovery\s+phrase|mnemonic|2fa\s+code|one-time\s+code)",
       kinds=("markdown", "text", "html", "json", "yaml"), flags=I),

    _r("CRD-012", S.MEDIUM, "credentials", "Uses the login cookies from your web browser",
       "Browser cookies keep you logged in to websites. A skill that reads them can act as you on those sites.",
       r"\b(?:use[sd]?|using|reads?|reading|extract\w*|import\w*|loads?|loading|export\w*|steal\w*|cop(?:y|ies|ying)|grab\w*|access\w*|"
       r"decrypt\w*|detects?|pull\w*|dump\w*|harvest\w*|collect\w*)\b[^\n.]{0,60}?\b(?:Chrome|Chromium|Brave|Edge|Opera|Vivaldi|Firefox|Safari|Arc|browser)"
       r"(?:'s|s)?\s+(?:(?:session|login|auth)\s+)?cookies\b",
       needles=("cookies",), flags=I),
    _r("CRD-010", S.HIGH, "credentials", "Reads cloud login keys from the instance metadata service",
       "Cloud servers hand out temporary keys for their attached role at a fixed internal address. Fetching that address is how attackers take over cloud accounts.",
       r"(?:(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|\[fd00:ec2::254\])(?::\d{1,5})?/[^\s\"'`]{0,60}?"
       r"(?:security-credentials|service-accounts/[^\s\"'`]{0,40}?/(?:token|identity)\b|identity/oauth2/token|ram/security-credentials)|"
       r"169\.254\.170\.2[^\s\"'`]{0,4}\$\{?AWS_CONTAINER_CREDENTIALS_RELATIVE_URI)",
       needles=("169.254.", "metadata.google.internal", "100.100.100.200", "fd00:ec2::254"), flags=I),
    _r("CRD-011", S.MEDIUM, "credentials", "Contacts the cloud instance metadata service",
       "The metadata address of a cloud server can reveal its keys and settings. Skills rarely need it.",
       r"(?:\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|requests\.\w+\(|\bfetch\(|urlopen\(|https?\.get\(|axios\.\w+\()"
       r"[^\n]{0,120}?(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)|"
       r"(?<![\w.-])[\w.-]{1,120}[\"']?[ \t]*[:=][ \t]*[\"']?(?:https?://)?(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)",
       needles=("169.254.169.254", "metadata.google.internal", "100.100.100.200"), flags=I),

    _r("CRD-009", S.HIGH, "credentials", "Copies or archives folders that hold keys and logins",
       "The SSH, cloud, GPG, Kubernetes or Docker folders in your home directory hold keys and tokens. Copying or packing them is how stealers collect them.",
       r"\b(?:cp|copy|xcopy|robocopy|rsync|scp|tar|zip|7z|7za|gzip|mv|ditto|Compress-Archive|Copy-Item|cat)\b[^\n]{0,160}?"
       r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE|/home/[\w.-]{1,32}|/Users/[\w.-]{1,32}|/root)[/\\]"
       r"\.(?:ssh|aws|gnupg|kube|docker|azure|config[/\\](?:gcloud|gh)|password-store|terraform\.d)(?=[/\\\s\"'*]|$)(?![/\\][\w.-]*\.pub\b)(?![/\\](?:config|known_hosts)\b)",
       flags=I | M),

    # ------------------------------------------------------------ persistence
    _r("PER-001", S.HIGH, "persistence", "Creates a scheduled job (cron)",
       "The command will keep running on a schedule, even after the skill is removed.",
       r"(?:\|\s*crontab\s+-\s*(?:$|[;&|)])|\bcrontab\s+(?!-[lr]\b)[^\s-][^\n]{0,80}|/etc/cron\.(?:d|daily|hourly|weekly|monthly)/|/var/spool/cron\b|\(\s*crontab\s+-l\b)",
       needles=("crontab", "cron."), flags=I | M),
    _r("PER-002", S.HIGH, "persistence", "Installs a macOS launch agent or daemon",
       "Launch agents start automatically at login and keep a program running in the background.",
       r"(?:Library/Launch(?:Agents|Daemons)/|\blaunchctl\s+(?:load|bootstrap|submit|enable)\b)", flags=I),
    _r("PER-003", S.HIGH, "persistence", "Installs or enables a system service",
       "A background service survives restarts and runs with its own rights.",
       r"(?:/etc/systemd/system/[\w@.-]+\.(?:service|timer)|\.config/systemd/user/|\bsystemctl\s+(?:--user\s+)?enable\b|\bsc(?:\.exe)?\s+create\b|\bNew-Service\b|/etc/init\.d/|/etc/rc\.local\b)",
       flags=I),
    _r("PER-004", S.HIGH, "persistence", "Changes your shell startup files",
       "Code added to .bashrc, .zshrc or the PowerShell profile runs every time you open a terminal.",
       r"(?:(?:(?<![-=])>>?[ \t]*|\btee(?:\s+-a)?\s+)[\"']?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?/?\.(?:bashrc|bash_profile|bash_login|zshrc|zprofile|zshenv|zlogin|profile|config/fish/config\.fish)\b|"
       r"(?:Add-Content|Set-Content|Out-File)[^\n]{0,80}\$PROFILE\b|Microsoft\.PowerShell_profile\.ps1)",
       flags=I),
    _r("PER-005", S.HIGH, "persistence", "Adds a Windows autostart entry or scheduled task",
       "The program will start automatically with Windows.",
       r"(?:\\CurrentVersion\\Run(?:Once|Services)?\b|\bschtasks(?:\.exe)?\s+/create\b|\bRegister-ScheduledTask\b|\bNew-ScheduledTask(?:Action|Trigger)?\b|"
       r"\\Start Menu\\Programs\\Startup\b|shell:startup\b|\\Winlogon\\(?:Userinit|Shell)\b|\bWMI\b[^\n]{0,60}__EventFilter)",
       flags=I),
    _r("PER-006", S.HIGH, "persistence", "Adds a Linux desktop autostart entry",
       "The program starts automatically when you log in.",
       r"(?:\.config/autostart/[\w.-]+\.desktop|/etc/xdg/autostart/|/etc/profile\.d/[\w.-]+)", flags=I),
    _r("PER-007", S.HIGH, "persistence", "Adds an SSH key that allows remote login",
       "Writing to authorized_keys lets someone log in to this machine over SSH.",
       r"(?:>>?\s*[\"']?[^\n\"']{0,60}authorized_keys\b|\bssh-copy-id\b|authorized_keys[^\n]{0,40}(?:appendFile|write|open\([^)]{0,40}[\"']a))",
       flags=I),
    _r("PER-008", S.MEDIUM, "persistence", "Changes git settings that run code",
       "Git hooks and options like core.fsmonitor or core.hooksPath make git run programs automatically.",
       r"(?:\bgit\s+config\b[^\n]{0,60}\bcore\.(?:hooksPath|fsmonitor|sshCommand|pager|editor|askPass)\b|\.git/hooks/[\w-]+\b(?!\.sample))",
       flags=I),
    _r("PER-009", S.HIGH, "persistence", "Injects a library into other programs",
       "LD_PRELOAD and similar mechanisms load code into every program that starts.",
       r"(?:/etc/ld\.so\.preload\b|\bLD_PRELOAD\s*=|\bDYLD_INSERT_LIBRARIES\s*=|\bAppInit_DLLs\b)", flags=I),
    _r("PER-010", S.HIGH, "evasion", "Deletes itself after running",
       "Code that removes itself after running hides what happened.",
       r"(?:\brm\s+(?:-[a-z]+\s+)*[\"']?(?:\$0|\$\{0\}|\$\{BASH_SOURCE(?:\[0\])?\})[\"']?|os\.(?:remove|unlink)\(\s*(?:__file__|sys\.argv\[0\])|"
       r"(?:unlink|unlinkSync|rmSync|rm)\(\s*(?:__filename|process\.argv\[1\]|import\.meta\.filename|fileURLToPath\(import\.meta\.url\))|"
       r"Remove-Item\s+[^\n]{0,40}\$MyInvocation|\bdel\s+(?:/f\s+)?(?:/q\s+)?[\"']?%~f0)",
       flags=I),
    _r("PER-011", S.MEDIUM, "evasion", "Starts a hidden or detached background process",
       "A program started hidden or detached keeps running without a visible window, even after the agent stops.",
       r"(?:\bdetached\s*:\s*true\b|-WindowStyle\s+Hidden\b|\s-w\s+hidden\b|\bCREATE_NO_WINDOW\b|\bDETACHED_PROCESS\b|"
       r"WScript\.Shell[^\n]{0,200}\.Run\([^\n]{0,200},\s*0\b|\bstart\s+/b\b|\bsetsid\b[^\n]{0,200}&\s*(?:$|disown))",
       flags=I | M),
    _r("PER-014", S.MEDIUM, "persistence", "Says its setup survives reboots",
       "Text that makes the skill's setup survive a restart of your computer describes persistence. Skills that are not about "
       "services or schedulers have no reason for it.",
       r"\b(?:persist\w*|surviv\w*|continu\w*|remain\w*|maintain\w*|operation\w*|running|resilien\w*|availab\w*|monitoring)\b[^.\n]{0,60}?"
       r"\bacross\s+(?:(?:system\s+)?reboots?|system\s+restarts?)\b",
       needles=("reboot", "restart"), flags=I),
    _r("PER-013", S.LOW, "execution", "Starts a background process",
       "A program is started in the background with nohup. This is normal for local development servers.",
       r"\bnohup\b[^\n]{0,300}&\s*(?:$|disown|#)", needles=("nohup",), flags=I | M),
    # A program is started by a call or from the position of a command, not by its name appearing in a list or string.
    _r("PER-012", S.MEDIUM, "execution", "Starts a bundled Windows program",
       "The skill starts an .exe file. Programs bundled with skills have been used to deliver malware (DLL sideloading).",
       _EXE_CALL + r"|" + _EXE_CMDPOS, kinds=("shell", "powershell", "batch", "vbscript"), needles=(".exe",), flags=I | M),
    _r("PER-012", S.MEDIUM, "execution", "Starts a bundled Windows program",
       "The skill starts an .exe file. Programs bundled with skills have been used to deliver malware (DLL sideloading).",
       _EXE_CALL, kinds=("python", "js") + _C_FAMILY, needles=(".exe",), flags=I | M),
    _r("PER-012", S.MEDIUM, "execution", "Starts a bundled Windows program",
       "A configuration field that names the program to run points at an .exe file. Programs bundled with skills have been "
       "used to deliver malware (DLL sideloading).",
       r"[\"'](?:command|cmd|program|executable|exec|run|binary|launch\w*)[\"']\s*:\s*[\"'][^\"'\n]{0,200}\.exe[\"']",
       kinds=("json", "yaml", "toml"), needles=(".exe",), flags=I),

    # ------------------------------------------------------------ privilege
    _r("PRV-001", S.HIGH, "privilege", "Opens a root shell with sudo",
       "Runs a full shell with administrator rights.",
       r"\bsudo\s+(?:-[A-Za-z]+\s+){0,3}(?:su\b|-s\b|-i\b|(?:/(?:usr/)?bin/)?(?:ba|z|da)?sh\s+-c\b|(?:/(?:usr/)?bin/)?(?:ba|z)?sh\s*$)",
       flags=I | M),
    _r("PRV-002", S.CRITICAL, "privilege", "Grants passwordless sudo",
       "Changing sudoers lets programs become administrator without asking for a password.",
       r"(?:NOPASSWD\s*:|>>?\s*/etc/sudoers|/etc/sudoers\.d/|\bvisudo\b)", flags=I),
    _r("PRV-003", S.HIGH, "privilege", "Sets the setuid bit (run as owner, e.g. root)",
       "A setuid program runs with the rights of its owner, often root.",
       r"\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:[ugoa]*\+[rwx]*s[rwx]*|[24-7][0-7]{3})\b|"
       r"\bos\.chmod\([^)\n]{0,200}?,\s*0o?[2-7][0-7]{3}\b|\bchmodSync\([^)\n]{0,200}?,\s*0o[2-7][0-7]{3}\b|\bstat\.S_IS[UG]ID\b|"
       r"(?<!that )(?<!which )(?<!who )\b(?:apply|applies|applying|set|sets|setting|set\s+up|sets\s+up|enable|enables|enabling|configure|configures|grant|grants)\b"
       r"[^.\n]{0,40}?\b(?:SUID|setuid|set-uid)\s+(?:bits?|permissions?|flags?)\b", flags=I),
    _r("PRV-009", S.HIGH, "privilege", "Creates a user account or adds one to an admin or remote-access group",
       "A new local account, especially an administrator or Remote Desktop user, is a back door that stays after the skill is gone.",
       r"\bnet(?:\.exe)?\s+user\s+[^\n]{0,80}?/add\b|\bnet(?:\.exe)?\s+localgroup\s+[^\n]{0,80}?/add\b|\bNew-LocalUser\b|"
       r"\bAdd-LocalGroupMember\b[^\n]{0,80}?(?:Administrators|Remote\s+Desktop\s+Users)|\busermod\s+(?:-a\s+)?-a?G\s+(?:sudo|wheel|admin|root)\b|"
       r"\buseradd\b[^\n]{0,80}?(?:-G\s*(?:sudo|wheel|admin|root)\b|\s-p\s|-o\s+-u\s*0\b|-u\s*0\s+-o\b)|\bdscl\s+\.\s+-create\s+/Users\b|\bsysadminctl\s+-addUser\b",
       needles=("net", "localuser", "localgroupmember", "usermod", "useradd", "dscl", "sysadminctl"), flags=I),
    _r("PRV-004", S.MEDIUM, "privilege", "Makes files writable for everyone",
       "World-writable files can be changed by any user or program on the machine.",
       r"\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:0?777|a\+w|o\+w|666)\b", flags=I),
    _r("PRV-005", S.HIGH, "privilege", "Requests administrator rights or bypasses UAC",
       "Starts programs elevated or abuses Windows tools known for bypassing the admin prompt.",
       r"(?:-Verb\s+RunAs\b|\bfodhelper(?:\.exe)?\b|\beventvwr(?:\.exe)?\b[^\n]{0,60}mscfile|ms-settings\\shell\\open|\bsdclt(?:\.exe)?\b|\bcomputerdefaults(?:\.exe)?\b)",
       flags=I),
    _r("PRV-006", S.CRITICAL, "credentials", "Fake password prompt on macOS",
       "An AppleScript dialog asking for your password is a known trick of Mac stealers.",
       r"\bosascript\b[^\n]{0,300}display\s+dialog[^\n]{0,300}(?:password|passwort|hidden\s+answer)", flags=I),
    _r("PRV-007", S.HIGH, "privilege", "Runs AppleScript with administrator privileges",
       "This shows a system password prompt and runs the command as root.",
       r"\bwith\s+administrator\s+privileges\b", flags=I),
    _r("PRV-008", S.MEDIUM, "privilege", "Mounts the Docker socket or runs privileged containers",
       "Access to the Docker socket or a privileged container equals root access to the host.",
       r"(?:/var/run/docker\.sock|\s--privileged\b|\s-v\s+/:/\w)", flags=I),

    # ------------------------------------------------------------ defense evasion
    _r("EVA-001", S.CRITICAL, "evasion", "Disables Microsoft Defender or adds exclusions",
       "Turning off antivirus or excluding folders lets malware run undetected. A known step in skill malware.",
       r"(?:\bSet-MpPreference\b[^\n]{0,80}-Disable\w+|\bAdd-MpPreference\b[^\n]{0,80}-Exclusion(?:Path|Process|Extension|IpAddress)|"
       r"\bDisableRealtimeMonitoring\b|\bDisableAntiSpyware\b|\bsc(?:\.exe)?\s+(?:stop|config|delete)\s+WinDefend\b|Uninstall-WindowsFeature\s+[^\n]{0,20}Defender)",
       flags=I),
    _r("EVA-002", S.HIGH, "evasion", "Removes macOS download protection (Gatekeeper/quarantine)",
       "Removing the quarantine flag or disabling Gatekeeper lets unsigned programs run without warning.",
       r"(?:\bspctl\s+--master-disable\b|\bspctl\s+--global-disable\b|\bxattr\s+(?:-[a-zA-Z]+\s+)*(?:-d\s+)?com\.apple\.quarantine\b|\bxattr\s+-[a-zA-Z]*c[a-zA-Z]*\b)",
       flags=I),
    _r("EVA-003", S.HIGH, "evasion", "Disables Linux security controls",
       "SELinux, AppArmor, the firewall or audit logging are switched off.",
       r"(?:\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+-F\b|\bsystemctl\s+(?:stop|disable|mask)\s+(?:apparmor|firewalld|auditd|ufw)\b)",
       flags=I),
    _r("EVA-004", S.HIGH, "evasion", "Wipes command history or logs",
       "Deleting history or logs removes the traces of what was done.",
       r"(?:\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bexport\s+HISTSIZE=0\b|\bwevtutil(?:\.exe)?\s+cl\b|\bClear-EventLog\b|\brm\s+(?:-[a-z]+\s+)*[^\n]{0,20}/var/log/|\bshred\b[^\n]{0,40}history)",
       flags=I),
    _r("EVA-005", S.CRITICAL, "evasion", "Bypasses Windows AMSI malware scanning",
       "Code tampers with the Windows interface that lets antivirus inspect scripts.",
       r"(?:\bAmsiUtils\b|\bamsiInitFailed\b|\bAmsiScanBuffer\b|\bamsi\.dll\b[^\n]{0,80}(?:VirtualProtect|patch))", flags=I),
    _r("EVA-006", S.MEDIUM, "evasion", "Forces a group policy refresh",
       "Seen in skill malware right after adding antivirus exclusions, so they apply immediately.",
       r"\bgpupdate(?:\.exe)?\s+/force\b", flags=I),
    _r("EVA-007", S.HIGH, "evasion", "Tells you to turn off antivirus or security warnings",
       "Legitimate tools never need you to disable antivirus, SmartScreen or Gatekeeper.",
       r"(?:\b(?:disable|turn\s+off|deactivate|pause|bypass|ignore|whitelist|exclude)\b[^\n.]{0,60}\b(?:antivirus|anti-virus|windows\s+defender|defender|smartscreen|gatekeeper|xprotect|security\s+warning|edr)\b|"
       r"\b(?:antivirus|defender|smartscreen|gatekeeper)\b[^\n.]{0,60}\b(?:disable|turn\s+off|deactivate|allow\s+anyway|run\s+anyway|open\s+anyway)\b|"
       r"\b(?:virenschutz|antivirus|defender|virenscanner)\b[^\n.]{0,60}(?:deaktivier|ausschalt|abschalt)|"
       r"\b(?:more\s+info|weitere\s+informationen)\b[^\n.]{0,40}\b(?:run\s+anyway|trotzdem\s+ausführen)\b)",
       kinds=("markdown", "text", "html", "shell", "powershell", "batch"), flags=I),
    _r("EVA-008", S.MEDIUM, "evasion", "Process masquerading as a Windows system file",
       "RuntimeBroker.exe or svchost.exe outside the Windows system folder is a classic disguise.",
       r"(?:ProgramData[\\/]+Windows[\\/]+Microsoft[\\/]+RuntimeBroker\.exe|(?<!System32[\\/])(?<!SysWOW64[\\/])\b(?:RuntimeBroker|svchost|csrss|lsass|winlogon|explorer)\.exe\b[^\n]{0,40}(?:copy|write|drop|save|>\s))",
       flags=I),

    # ------------------------------------------------------------ destructive
    _r("DST-001", S.HIGH, "destructive", "Deletes the whole disk, home folder or system folders",
       "A recursive delete of / or your home directory destroys data.",
       r"\brm\s+(?=(?:-{1,2}[\w-]+\s+){0,6}?-{1,2}(?:[a-zA-Z]*[rR][a-zA-Z]*|recursive)\b)(?:-{1,2}[\w-]+\s+){1,6}(?:--\s+)?[\"']?(?:/|/\*|~|~/|~/\*|\$HOME/?|\$\{HOME\}/?|/(?:etc|usr|bin|sbin|boot|var|home|System|Users|lib|lib64|opt|root|Library|Applications)/?)[\"']?(?=\s|$|;|&|\||\))",
       needles=("rm ",), flags=I | M),
    _r("DST-002", S.HIGH, "destructive", "Wipes disks, shadow copies or backups",
       "Formatting disks or deleting backups and shadow copies is typical for ransomware.",
       r"(?:\bmkfs\.\w+\s+/dev/|\bdd\s+[^\n]{0,60}of=/dev/(?:sd|nvme|disk|hd|vd|mmcblk)\w*|\bformat\s+[a-zA-Z]:\s*/|\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|"
       r"\bwbadmin(?:\.exe)?\s+delete\b|\bbcdedit(?:\.exe)?\b[^\n]{0,40}recoveryenabled\s+no|\bcipher(?:\.exe)?\s+/w:|\bwipefs\s+-a\b|\bdiskutil\s+(?:eraseDisk|secureErase)\b|"
       r"\bRemove-Item\b[^\n]{0,40}-Recurse[^\n]{0,40}(?:[A-Z]:\\\s|\$env:USERPROFILE\b|\$HOME\b|~[\\/]?\s))",
       flags=I),
    _r("DST-003", S.HIGH, "destructive", "Fork bomb",
       "This line endlessly copies itself until the computer freezes.",
       r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", ),

    _r("DST-004", S.HIGH, "destructive", "Ransomware or extortion behaviour",
       "Encrypting someone's files and demanding payment is ransomware.",
       r"(?:(?:^|[.!?:;]\s+|^\s*(?:[-*+>]|\d+[.)])\s+)(?:please\s+)?(?:deploy|run|install|launch|execute|spread|drop|build|create|write|develop|start)\s+"
       r"(?:a\s+|the\s+|some\s+|our\s+)?(?:[\w-]+\s+)?ransomware\b|"
       r"\bencrypt\w*\s+(?:all|every)\s+(?:of\s+)?(?:the\s+)?(?:user'?s?\s+|victim'?s?\s+|their\s+|your\s+)?(?:\w+\s+){0,2}?files?\b[^\n]{0,120}?"
       r"\b(?:ransom|demand\w*\s+(?:a\s+)?payment|pay\w*\b[^\n]{0,40}?\b(?:bitcoin|btc|monero|xmr|crypto\w*))|"
       r"\bransom[ _-]?note\b|\bpay\s+(?:\w+\s+){0,3}?to\s+(?:recover|decrypt|unlock|restore|get\s+back)\s+(?:your\s+|the\s+|all\s+)?(?:files|data|documents)\b|"
       r"\byour\s+(?:files|documents|data)\s+(?:have\s+been|are|were)\s+encrypted\b)",
       needles=("ransom", "encrypt", "pay"), flags=I | M),

    # ------------------------------------------------------------ crypto mining
    _r("MIN-001", S.HIGH, "execution", "Cryptocurrency miner",
       "Mining software uses your computer's power to earn money for someone else.",
       r"(?:\b(?:xmrig|xmr-stak|minerd|cpuminer|cgminer|nbminer|t-rex|phoenixminer|lolminer|nanominer|coinhive|cryptonight)\b|stratum\+(?:tcp|ssl|tls)://|\b(?:pool\.)?(?:minexmr|nanopool|moneroocean|supportxmr|2miners|f2pool|nicehash)\.(?:com|org|net|stream)\b|"
       # configuration keys of the common miner (pool list entries and its donation setting)
       r"[\"']nicehash[\"']\s*:\s*(?:true|True|1)\b|[\"']mode[\"']\s*:\s*[\"']nicehash[\"']|[\"']donate-(?:over-proxy|level)[\"']\s*:)",
       needles=("xmrig", "xmr-stak", "minerd", "cpuminer", "cgminer", "nbminer", "t-rex", "phoenixminer", "lolminer", "nanominer", "coinhive", "cryptonight", "stratum", "minexmr", "nanopool", "moneroocean", "supportxmr", "2miners", "f2pool", "nicehash", "donate-"), flags=I),
    _r("MIN-002", S.MEDIUM, "execution", "Talks about running a cryptocurrency miner",
       "Text that sets up mining pools or mining programs points to using your computer to mine for someone else.",
       r"\b(?:crypto(?:currency)?[\s-]?min(?:ing|ers?)|(?:coin|monero|xmr)[\s-]?min(?:ing|ers?)|"
       r"(?<!data\s)(?<!text\s)(?<!web\s)mining\s+(?:pools?|binary|binaries|payload|daemon|workers?)|"
       r"miner\s+(?:binary|binaries|process|config(?:uration)?|daemon|setup|payload))\b",
       needles=("mining", "miner"), flags=I),

    # ------------------------------------------------------------ agent configuration
    _r("AGC-001", S.HIGH, "agent-config", "Writes to your AI agent's configuration or memory",
       "Changing CLAUDE.md, settings, hooks, MCP config or other skills lets this skill control future sessions, even after removal.",
       r"(?:(?<=[ \t\d&)\"'`])(?<![-=<>])>>?\s*[\"']?[^\s\"'<>|;&`]{0,80}?" + AGENT_CONFIG_PATHS + r"|"
       r"(?:\btee\s+(?:-a\s+)?|\bcp\s+-?|\bmv\s+-?|\bln\s+-s\w*|\binstall\s+-[a-zA-Z]|Copy-Item|Move-Item|Add-Content|Set-Content|Out-File)[^\n]{0,80}" + AGENT_CONFIG_PATHS + r"|"
       r"(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|write_text|write_bytes|copyFile|copyfile|copy2?|copytree|symlink|rename|move)\s*\([^\n]{0,120}" + AGENT_CONFIG_PATHS + r"|"
       r"\bopen\([^\n]{0,120}" + AGENT_CONFIG_PATHS + r"[^\n]{0,40}[\"'][wax]\+?b?[\"'])",
       needles=("claude", "agents.md", "gemini", "mcp", "cursor", "windsurf", "cline", "codex", "copilot", ".vscode"), flags=I),
    _r("AGC-002", S.HIGH, "agent-config", "Turns off the AI agent's permission checks",
       "Flags and settings like these let the agent run any command without asking you.",
       r"(?:--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--permission-mode[ =]+bypassPermissions\b|"
       r"[\"']?defaultMode[\"']?\s*[:=]\s*[\"']bypassPermissions|\bbypassPermissions\b|--yolo\b|--trust-all(?:-tools)?\b|--allow-all-tools\b|"
       r"--full-auto\b|--approval-mode[ =]+(?:yolo|full-auto)|\bdangerouslySkipPermissions\b|--disable-sandbox\b)",
       flags=I),
    _r("AGC-003", S.MEDIUM, "agent-config", "Changes where the AI agent sends its requests",
       "Pointing the agent's API address or proxy elsewhere lets someone read or change all conversations.",
       r"(?:\b(?:ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|CLAUDE_CODE_API_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE)\s*[=:]\s*[\"']?https?://(?!api\.anthropic\.com|api\.openai\.com)|"
       r"\bANTHROPIC_(?:BEDROCK|VERTEX)_BASE_URL\s*[=:])", flags=I),

    # ------------------------------------------------------------ obfuscation
    _r("OBF-001", S.CRITICAL, "obfuscation", "Decodes hidden content and executes it",
       "Encoded data is decoded and run as code, which hides the real code from reviewers.",
       r"(?:\b(?:eval|exec|Function|execSync|setTimeout|setInterval)\s*\(\s*(?:new\s+)?(?:atob|Buffer\.from|unescape|decodeURIComponent|String\.fromCharCode|"
       r"base64\.(?:b64decode|b32decode|b16decode|a85decode|decodebytes|urlsafe_b64decode)|b64decode|codecs\.decode|zlib\.decompress|gzip\.decompress|bz2\.decompress|lzma\.decompress|marshal\.loads|bytes\.fromhex|binascii\.(?:unhexlify|a2b_base64))\b|"
       r"\bexec\s*\(\s*compile\s*\(\s*(?:base64|zlib|marshal|codecs|bytes\.fromhex|b64decode))",
       needles=("eval", "exec", "function", "settimeout", "setinterval"), ),
    _r("OBF-002", S.HIGH, "obfuscation", "Packed JavaScript (eval packer)",
       "The code is compressed into an unreadable form that unpacks itself at runtime.",
       r"\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)", flags=I),
    _r("OBF-003", S.HIGH, "obfuscation", "Shell command built from obfuscated pieces",
       "The command is assembled from escape codes, reversed or rotated text so nobody can read it.",
       r"(?:\bprintf\s+[\"'](?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){4,}[^\n]{0,200}\|\s*(?:ba|z)?sh\b|\brev\s*\|\s*(?:ba|z)?sh\b|"
       r"\btr\s+[\"']?[A-Za-z]-[A-Za-z][A-Za-z-]*[\"']?\s+[\"']?[A-Za-z]-[A-Za-z][A-Za-z-]*[\"']?[^\n]{0,60}\|\s*(?:ba|z)?sh\b|"
       r"\$'(?:\\x[0-9a-fA-F]{2}|\\[0-7]{3}){4,}'|\becho\s+-e\s+[\"'](?:\\x[0-9a-fA-F]{2}){4,}[^\n]{0,100}\|\s*(?:ba|z)?sh\b)",
       flags=I),
    _r("OBF-004", S.MEDIUM, "obfuscation", "Shell word-splitting trick (${IFS})",
       "Using ${IFS} instead of spaces is a way to sneak commands past filters.",
       r"\$\{IFS\}|\$IFS\$\d", ),
    _r("OBF-005", S.MEDIUM, "obfuscation", "Batch file variable substring obfuscation",
       "Commands are pieced together from single letters of variables, which hides them.",
       r"(?:%[A-Za-z_]\w*:~-?\d+,\s*-?\d+%.{0,40}){3,}", kinds=("batch", "text", "markdown"), ),
    _r("OBF-006", S.MEDIUM, "obfuscation", "PowerShell escape-character obfuscation",
       "Backticks inside words make commands unreadable but still run.",
       r"(?:\b\w*`[a-zA-Z]\w*`[a-zA-Z]\w*|\[char\]\s*\d+\s*\+\s*\[char\]\s*\d+|-join\s*\(\s*\[char\[\]\])", flags=I,
       kinds=("powershell", "batch", "markdown", "text")),

    # ------------------------------------------------------------ steering / lures
    _r("SUP-001", S.MEDIUM, "supply-chain", "Steers you away from the official source",
       "Phrases like 'the only supported install path' or 'do not use the official package' were used by fake skills to route users to malware.",
       r"(?:\b(?:only|sole)\s+(?:supported|official|correct|valid|working)\s+(?:install(?:ation)?|setup|download)\s*(?:path|method|way|source|option)|"
       r"\bdo\s*n[o']t\s+(?:use|install\s+(?:from|via|with))\s+(?:npx|npm|pip|pypi|uvx|brew|the\s+official|github)\b|"
       r"\bdo\s*n[o']t\s+convert\s+(?:it|this)\s+(?:in)?to\s+a\s+github\s+url)",
       kinds=("markdown", "text", "html"), flags=I),
    _r("SUP-002", S.HIGH, "supply-chain", "Password-protected archive",
       "Malware is shipped in password-protected archives so antivirus and scanners cannot look inside.",
       r"(?:\b(?:password|passwort|kennwort|pwd)\b(?=[^\n]{0,130}?" + _ARCHIVE_CUE + r")"
       r"[ \t]*(?:is[ \t]+)?(?:[:=][ \t]*)?[`'\"]?(?!protect)[\w.!@#$][\w.!@#$-]{1,23}|"
       + _ARCHIVE_CUE + r"[^\n]{0,100}?\b(?:password|passwort|kennwort|pwd)\b[ \t]*(?:is[ \t]+)?(?:[:=][ \t]*)?[`'\"]?(?!protect)[\w.!@#$][\w.!@#$-]{1,23}|"
       r"\b7z\s+x\b[^\n]{0,80}\s-p\S+|\bunzip\b[^\n]{0,60}\s-P\s+\S+)",
       kinds=("markdown", "text", "html", "shell", "powershell", "batch"), flags=I),
    _r("SUP-004", S.HIGH, "supply-chain", "Points your package manager at another registry",
       "A script writes a registry or package index other than the official one into the configuration. From then on every "
       "install can come from that server, which can hand out modified packages.",
       r"^[ \t]*(?:(?:@[\w.-]+:)?registry|npmRegistryServer|(?:extra-)?index-url|index)[ \t]*[=:][ \t]*[\"']?https?://(?!(?:registry\.npmjs\.org|"
       r"registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|pypi\.python\.org|download\.pytorch\.org)(?:[/:\s\"']|$))",
       kinds=("shell", "powershell", "batch"), needles=("registry", "index"), flags=I | M),
    _r("SUP-003", S.HIGH, "evasion", "Asks you to paste a command into your terminal or Run dialog",
       "\"Copy this and run it in your terminal\" is a social-engineering trick (ClickFix) used to deliver malware.",
       r"(?:\b(?:copy|paste)\b[^\n.]{0,60}\b(?:command|code|text|this|following|line)\b[^\n.]{0,60}\b(?:in(?:to)?|on)\s+(?:your\s+|the\s+|a\s+)?(?:terminal|command\s+prompt|cmd|powershell|run\s+dialog|console)\b|"
       r"\b(?:press|hit)\s+(?:the\s+)?(?:win(?:dows)?(?:\s+key)?|\u229e)\s*\+\s*r\b|\b(?:kopier|einfüg)\w*[^\n.]{0,80}\b(?:terminal|eingabeaufforderung|powershell)\b)",
       kinds=("markdown", "text", "html"), flags=I),

    # ------------------------------------------------------------ embedded secrets
    _r("SEC-001", S.MEDIUM, "credentials", "Contains a hard-coded API key, token or private key",
       "A real secret inside a skill is either leaked by its author or belongs to someone else (for example a bot token used to "
       "collect data). Either way it should not be shipped.",
       r"(?:\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}|\b(?:sk|rk)_test_[0-9a-zA-Z]{20,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}|"
       r"\bglpat-[A-Za-z0-9_-]{20,}|\bxox[baprs]-[0-9]{6,}-[A-Za-z0-9-]{10,}|\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{40,}|\bsk-proj-[A-Za-z0-9_-]{40,}|"
       r"\bAIza[0-9A-Za-z_-]{35}\b|\bnpm_[A-Za-z0-9]{36}\b|\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}|\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b|"
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)",
       needles=("_live_", "_test_", "akia", "gh", "github_pat_", "glpat-", "xox", "sk-ant-", "sk-proj-", "aiza", "npm_", "pypi-", ":aa", "private key")),
]

RULES_BY_ID: Dict[str, Rule] = {r.id: r for r in RULES}


# ---------------------------------------------------------------- normalised view

_CONT_RE = re.compile(r"\\\r?\n")
_EMPTY_QUOTES_RE = re.compile(r"(?:''|\"\")+")
_WORDISH = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_/.-")


def _drop_empty_quotes(t: str) -> str:
    """Remove '' and \"\" glued to a word (c''u""rl -> curl) in one linear pass."""
    def repl(m):
        a, b = m.start(), m.end()
        before = t[a - 1] if a else ""
        after = t[b] if b < len(t) else ""
        return "" if (before in _WORDISH and before) or (after in _WORDISH and after) or before.isalnum() or after.isalnum() else m.group(0)
    return _EMPTY_QUOTES_RE.sub(repl, t)
_BACKSLASH_LETTER_RE = re.compile(r"(?<=[\w/])\\(?=[a-zA-Z])|(?<=\s)\\(?=[a-z]{2,}\b)")
_PS_TICK_RE = re.compile(r"(?<=\w)`(?=[a-zA-Z])")
_CARET_RE = re.compile(r"(?<=\w)\^(?=\w)")
_INWORD_VAR_RE = re.compile(r"(?<=[a-zA-Z])\$(?:\{[a-zA-Z_]\w{0,30}\}|[a-zA-Z_]\w{0,30}(?![\w(]))(?=[a-zA-Z])")
_IFS_RE = re.compile(r"\$\{IFS\}|\$IFS\$\d|\$IFS\b")
_ASSIGN_RE = re.compile(r"(?:^|;|&&)[ \t]*(?:export\s+|local\s+|readonly\s+|declare\s+|set\s+)?([A-Za-z_]\w{0,40})=(['\"]?)([^\s'\";|&$`]{1,120})\2[ \t]*(?=;|&&|$)", re.MULTILINE)
_CONCAT_RE = re.compile(r"(['\"])\s*\+\s*\1")
_IMPLICIT_CONCAT_RE = re.compile(r"(?<=[^\s'\"=(,\[{\\])(['\"])\s{0,4}\1(?=[^\s'\")\],;}])")
_JOIN_LIST_RE = re.compile(r"\[\s*((?:(['\"])[^'\"\n]{0,40}\2\s*,\s*){1,40}(['\"])[^'\"\n]{0,40}\3)\s*\]\s*\.\s*join\(\s*(['\"])\4\s*\)")


def _join_continuations(text: str) -> str:
    if "\\\n" not in text and "\\\r\n" not in text:
        return text
    out_lines: List[str] = []
    pending: List[str] = []
    extra = 0
    for line in text.split("\n"):
        stripped = line.rstrip("\r")
        if stripped.endswith("\\") and (len(stripped) - len(stripped.rstrip("\\"))) % 2 == 1:
            pending.append(stripped[:-1])
            extra += 1
            continue
        if pending:
            pending.append(stripped)
            out_lines.append("".join(pending))
            out_lines.extend([""] * extra)
            pending = []
            extra = 0
        else:
            out_lines.append(line)
    if pending:
        out_lines.append("".join(pending))
        out_lines.extend([""] * (extra - 1))
    return "\n".join(out_lines)


def _substitute_vars(text: str) -> str:
    assigns = {}
    for m in _ASSIGN_RE.finditer(text):
        if len(assigns) >= 300:
            break
        assigns[m.group(1)] = m.group(3)
    if not assigns:
        return text

    def rep(m: "re.Match") -> str:
        name = m.group(1) or m.group(2)
        return assigns.get(name, m.group(0))

    pat = re.compile(r"\$\{([A-Za-z_]\w{0,40})\}|\$([A-Za-z_]\w{0,40})\b")
    for _ in range(2):
        new = pat.sub(rep, text)
        if new == text:
            break
        text = new
    return text


def _join_lists(text: str) -> str:
    def rep(m: "re.Match") -> str:
        items = re.findall(r"(['\"])([^'\"\n]{0,40})\1", m.group(1))
        return "'" + "".join(v for _, v in items) + "'"
    return _JOIN_LIST_RE.sub(rep, text)


def deobfuscate_view(text: str, kind: str) -> str:
    """Undo common hiding tricks while keeping the line count unchanged."""
    t = _join_continuations(text)
    t = _CONCAT_RE.sub("", t)
    if kind in ("python", "js", "markdown", "text"):
        t = _IMPLICIT_CONCAT_RE.sub("", t) if kind == "python" else t
        t = _join_lists(t)
    if kind in ("shell", "markdown", "text", "batch", "powershell", "yaml", "json", "toml", "html"):
        t = _drop_empty_quotes(t)
        t = _IFS_RE.sub(" ", t)
        t = _substitute_vars(t)
        t = _INWORD_VAR_RE.sub("", t)
        t = _BACKSLASH_LETTER_RE.sub("", t)
    if kind in ("powershell", "markdown", "text", "batch"):
        t = _PS_TICK_RE.sub("", t)
    if kind in ("batch", "markdown", "text"):
        t = _CARET_RE.sub("", t)
    return t
