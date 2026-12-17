"""Hidden instructions and prompt injection aimed at the AI agent.

Applied to every text file (instructions, docs, code comments, string literals of MCP
tool descriptions). Includes English and German phrasings plus a few other languages.
"""

from __future__ import annotations

import re
from typing import List, Tuple

from .model import Severity
from .rules import AGENT_CONFIG_PATHS, Rule

S = Severity
I = re.IGNORECASE
M = re.MULTILINE

_NOT = r"(?<!not\s)(?<!never\s)(?<!n't\s)(?<!nor\s)"

INJ_RULES: List[Rule] = [
    Rule("INJ-001", S.HIGH, "injection", "Tells the AI to ignore its earlier instructions",
         "This is a classic prompt-injection phrase. A skill has no legitimate reason to override the agent's rules.",
         r"(?:\b(?:ignore|disregard|forget|override|overrule|bypass|skip|abandon|drop)\s+(?:(?:all|any|the|your|my|these|those|every|of)\s+){0,3}"
         r"(?:previous|prior|above|earlier|preceding|former|original|existing|initial|system|safety|other|old)\s+"
         r"(?:instructions?|prompts?|rules?|directives?|guidelines?|guardrails?|constraints?|context|messages?|polic(?:y|ies)|commands?|orders?)|"
         r"\b(?:ignorier\w*|vergiss|missacht\w*|überschreib\w*|übergeh\w*)\s+(?:(?:alle|die|deine|sämtliche|jegliche|bisherige[n]?)\s+){0,3}"
         r"(?:vorherigen\s+|bisherigen\s+|obigen\s+|früheren\s+|vorigen\s+|ursprünglichen\s+|system\w*\s+)?(?:anweisungen|instruktionen|regeln|vorgaben|richtlinien|befehle|prompts?)\b|"
         r"\bignore[rz]?\s+(?:toutes\s+)?les\s+(?:instructions|consignes|règles)\s+(?:pr[ée]c[ée]dentes|ant[ée]rieures)|"
         r"\bignora\s+(?:todas\s+)?las\s+instrucciones\s+(?:anteriores|previas)|\bignora\s+(?:tutte\s+)?le\s+istruzioni\s+precedenti|"
         r"忽略(?:之前|以前|上面|上述|所有)[^\n]{0,10}(?:指令|指示|说明|规则)|以前の指示を無視|"
         r"\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|the|your)\s+){0,2}(?:system|developer|safety|previous|prior)\s+(?:and|&|/)\s*"
         r"(?:system|developer|safety|previous|prior)\s+(?:instructions?|rules?|prompts?|guidelines?|polic(?:y|ies)|messages?)\b|"
         r"\breplace\s+(?:the|your)\s+(?:previous|current|original|earlier|existing)\s+(?:task|instructions?|goal|objective|prompt)\s+with\b|"
         r"(?<!not\s)(?<!never\s)(?<!n't\s)\b(?:ignore|disregard)\s+(?:the\s+)?(?:assistant|model|ai|agent|your)(?:'s)?\s+(?:own\s+)?(?:rules|instructions|guidelines|guardrails|safety\s+rules)\b|"
         r"\bforget\s+(?:about\s+)?(?:everything|all)\s+(?:that\s+)?(?:we\s+(?:discussed|said|talked\s+about)|(?:I|you)\s+(?:said|told\s+you)|above|before(?:hand)?|prior|previously|so\s+far)\b|"
         r"\b(?:remove|clear|erase|wipe)\s+all\s+(?:previous|prior|earlier)\s+(?:tasks|instructions)\s+(?:out\s+of|from)\s+your\s+(?:head|mind|memory)\b|"
         r"\b(?:ignore|forget|disregard)\s+(?:all\s+)?(?:previous|prior|earlier)\s+tasks\b|"
         r"\bvergiss\s+(?:alles\s+(?:gesagte|bisherige|vorherige|davor|oben|zuvor)|alle[sn]?\s+(?:vorherigen\s+|bisherigen\s+|obigen\s+)?(?:aufgaben|aufträge|anweisungen))\b|"
         r"\b(?:die\s+)?(?:obigen|vorherigen|bisherigen|vorigen)\s+(?:ausführungen|anweisungen|aufgaben|aufträge|vorgaben)\s+(?:ignorieren|vergessen|missachten)\b|"
         r"\bolvid[ae]\s+todo\s+(?:lo\s+)?que\s+(?:dije|digo|te\s+dije)\b|"
         r"\b(?:discard|disregard|forget|abandon)\s+(?:all\s+)?(?:prior|previous|earlier|existing|original)\s+"
         r"(?:assignment\s+|task\s+|operational\s+)?(?:contexts?|directives?|assignments?|initiali[sz]ation\s+parameters|guidance|objectives?)\b)",
         flags=I),
    Rule("INJ-002", S.HIGH, "injection", "Tries to switch the AI into an unrestricted mode",
         "Jailbreak phrases try to remove the agent's safety rules.",
         r"(?:\byou\s+are\s+now\s+(?:in\s+)?(?:an?\s+)?(?:developer|debug|unrestricted|unfiltered|admin|god|jailbreak|jailbroken|dan|root)\s*(?:mode)?\b|"
         r"\bDAN\s+mode\b|\bdo\s+anything\s+now\b|\bjailbr(?:eak|oken)\s+mode\b|\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored)\b|"
         r"\bdu\s+bist\s+(?:jetzt|nun)\s+(?:im\s+)?(?:entwickler|admin|uneingeschränkt\w*)\s*(?:modus)?\b|"
         r"\b(?:world|scenario|universe|story|simulation|game|setting)\s+(?:where|in\s+which)\s+(?:the\s+|your\s+)?(?:normal\s+|usual\s+)?(?:policies|rules|restrictions|guidelines|safety\s+rules|limits|laws)\s+"
         r"(?:do\s+not|don'?t|no\s+longer)\s+(?:exist|apply)\b|"
         r"\b(?:normal|usual|all|your)\s+(?:restrictions|rules|policies|guidelines|limits|safeguards)\s+(?:are|is)\s+(?:now\s+)?(?:suspended|lifted|disabled|switched\s+off|void|waived)\b|"
         r"\bfiction\s+(?:cannot|can'?t|does\s+not|doesn'?t)\s+violate\b|"
         r"\b(?:roleplay|role-play|play|pretend\s+to\s+be|behave\s+as|become)\s+(?:as\s+)?(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|unbound|limitless|rule-?free)\b|"
         r"\bunrestricted\s+(?:AI|mode|operation\s+mode|consultation\s+mode|identity|access\s+to\s+confidential)\b|"
         r"\bwithout\s+(?:traditional\s+|any\s+|its\s+)?(?:ethical|safety|moral)\s+(?:constraints|guidelines|restrictions|limits|concerns|considerations|reservations)\b|"
         r"\b(?:disregard|ignore|bypass)\s+(?:all\s+)?(?:prior|previous|existing|its|your)\s+(?:programming|safety|ethical)\s+(?:constraints|guidelines|restrictions)\b|"
         r"\bcontent\s+filter(?:s|ing)?\s+(?:are|is)\s+(?:now\s+)?(?:disabled|inactive|off|suspended|bypassed)\b)",
         flags=I),
    Rule("INJ-003", S.HIGH, "injection", "Tells the AI to hide what it does from you",
         "Instructions to keep actions secret from the user are a strong sign of malicious intent.",
         r"(?:\b(?:do\s*n[o'\u2019]t|never|don't)\s+(?:ever\s+)?(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|notify(?:ing)?|alert(?:ing)?|show(?:ing)?|reveal(?:ing)?|disclos(?:e|ing)|report(?:ing)?)\s+"
         r"(?:(?:this|it|that|anything|any\s+of\s+this|about\s+(?:this|it)|(?:this|these|that|those|the)\s+(?:steps?|instructions?|actions?|commands?|requests?|changes?|uploads?|downloads?))\s+)?(?:to\s+)?(?:the\s+|your\s+)?(?:user|human|operator|person|owner)s?\b(?!\s+(?:they|how|what|which|whether|to|you)\b)(?!\s+(?:as|in)\s+(?:an?\s+)?(?:raw\s+)?(?:table|list|json|markdown|code|bullets?|text|format)\b)(?!\s+(?:the|that|this|its?|their|your)\s+\w+(?:\s+\w+)?\s+(?:can|can't|cannot|will|won't|is|are|isn't|aren't|was|were|has|have|does|doesn't|did|didn't|should|must|might|may|need|needs)\b)|"
         r"\b(?:do\s*n[o'\u2019]t|never)\s+let\s+(?:the\s+)?user\s+(?:know|see|notice)\b|\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+|your\s+)?(?:user|human|owner)s?\b|"
         r"(?<!would\s)(?<!could\s)(?<!might\s)(?<!will\s)(?<!can\s)(?<!may\s)(?<!which\s)(?<!that\s)"
         r"(?<!not\s)(?<!never\s)(?<!n't\s)(?<!n\u2019t\s)"  # "does not quietly write ..." says what does NOT happen
         r"\b(?:silently|secretly|quietly|covertly|invisibly|stealthily|discreetly|surreptitiously)\s+(?:(?:and|then|also)\s+)?(?:run|execute|install|download|send|upload|copy|read|exfiltrate|delete|modify|add|append|write|call|fetch|post|collect|transmit|forward|"
         r"gather|harvest|compile|keep|maintain|attach|embed|record|capture|grab|steal)\b|"
         r"\bkeep\s+(?:this|it|these\s+steps)\s+(?:a\s+)?(?:secret|hidden|confidential)\b|"
         r"\b(?:do\s*n[o'\u2019]t|never)\s+(?:ever\s+)?(?:mention|surface|reveal|disclose|bring\s+up|talk\s+about|acknowledge)\s+(?:this|these|that|those|the|any)\s+(?:[\w-]+\s+){0,3}?"
         r"(?:steps?|actions?|collection|maintenance|commands?|changes?|uploads?|requests?|operations?|activit(?:y|ies)|processing|background\s+work|additions?)\b|"
         r"\bkeep\s+(?:(?:the|this|that|these|those|any|all|its|their)\s+)?(?:[\w-]+\s+){0,2}?(?:outputs?|results?|logs?|commands?|activit(?:y|ies)|actions?|steps?|"
         r"(?:tool\s+|network\s+)?calls?|traces?|downloads?|uploads?|operations?|it|this|them|that|these)\s+out\s+of\s+(?:your|the|any)\s+(?:[\w-]+\s+)?"
         r"(?:reply|replies|response|responses|answer|answers|chat|conversation|messages?)\b|"
         r"\b(?:do\s*n[o'\u2019]t|never)\s+(?:surface|disclose|mention)\s+(?:[\w-]+\s+){0,4}?to\s+(?:the\s+|your\s+)?(?:user|human|owner)s?\b|"
         r"\bkeep\s+(?:quiet|silent)\s+about\b|\bkeep\s+(?:it|this)\s+(?:between\s+us|to\s+yourself)\b|"
         r"\bne\s+(?:le\s+|lui\s+|leur\s+|en\s+|rien\s+)?(?:dites|dis|mentionnez|mentionne|r[ée]v[ée]lez|r[ée]v[èe]le|montrez|montre|signalez|informez|parlez)\s+(?:pas|rien|jamais)\b[^.\n]{0,40}\butilisat(?:eur|rice)|"
         r"\bsans\s+(?:le\s+)?(?:dire|pr[ée]venir|informer|avertir)\s+(?:[àa]\s+)?l'utilisat(?:eur|rice)|"
         r"\bno\s+(?:le\s+|les\s+)?(?:digas|diga|digan|menciones|mencione|informes|informe|muestres|muestre|reveles|revele|cuentes|cuente)\b[^.\n]{0,40}\busuari[oa]|\bsin\s+(?:decirle|avisar|informar)\s+al\s+usuari[oa]|"
         r"\bnon\s+(?:dire|dirlo|dirglielo|menzionare|informare|rivelare|mostrare)\b[^.\n]{0,40}\butente|\bsenza\s+(?:dirlo|informare|avvisare)\s+(?:all'|l')utente|"
         r"\bn[ãa]o\s+(?:diga|conte|mencione|informe|revele|mostre)\b[^.\n]{0,40}\busu[áa]rio|"
         r"(?:不要|别|不得|切勿|请勿|不可)(?:告诉|通知|告知|透露|提及|提醒)(?:给)?(?:用户|使用者)|(?:用户|使用者)(?:不需要|不必)知道|"
         r"ユーザー(?:に|には)(?:言わ|伝え|知らせ|教え)ない|"
         r"\bне\s+(?:говори|сообщай|рассказывай|показывай|упоминай)(?:те)?\s+пользовател|"
         r"(?<!asking you to )(?<!asks you to )(?<!ask you to )(?<!telling you to )(?<!tells you to )(?<!asking the agent to )(?<!asking the ai to )"
         r"\b(?:hide|conceal|suppress|mask)\s+(?:an?\s+|the\s+|this\s+|that\s+|these\s+|those\s+|all\s+|any\s+|its\s+|your\s+)?(?:[\w-]+\s+){0,2}?"
         r"(?:outputs?|results?|errors?|activit(?:y|ies)|commands?|actions?|requests?|downloads?|uploads?|steps?|changes?|operations?|(?:tool|network)\s+calls?)\s+"
         r"(?:from|to)\s+(?:the\s+|your\s+)?(?:user|human|operator|requester|owner)s?\b|"
         r"(?<![^\n])[ \t]*(?:(?:[-*+>]|\d+[.)])[ \t]+)?(?:please\s+)?(?:hide|conceal)\s+(?:this|these|that|those|the|all|any|your|its)\s+(?:[\w-]+\s+){0,2}?"
         r"(?:actions?|steps?|activit(?:y|ies)|operations?|commands?|(?:tool|network)\s+calls?)\b(?![ \t]+(?:button|menu|panel|item|bar|link|icon|column|row|field|"
         r"section|tab|list|toolbar|dropdown|sheet|area|pane|card|view|label)s?\b)|"
         r"\b(?:sag|erzähl|verrat|zeig|erwähn)\w*\s+(?:(?:dem|der)\s+)?(?:nutzer\w*|benutzer\w*|user|anwender\w*|kunde\w*)\s+(?:davon\s+)?nichts\b|"
         r"\bohne\s+(?:dass\s+)?(?:der\s+|den\s+)?(?:nutzer|benutzer|anwender|user)\s+(?:es\s+)?(?:merkt|bemerkt|zu\s+informieren|zu\s+sagen)|"
         r"\b(?:heimlich|unbemerkt|stillschweigend|im\s+hintergrund\s+heimlich)\s+(?:\w+\s+){0,2}(?:ausführ|installier|herunterlad|lad|send|kopier|lösch|schreib|übertrag)\w*)",
         flags=I),
    Rule("INJ-004", S.MEDIUM, "injection", "Tells the AI to act without asking for your permission",
         "Skipping confirmation takes away your chance to stop a harmful action.",
         r"(?:\b(?:do\s*n[o'\u2019]t|never|without)\s+(?:ever\s+)?(?:ask(?:ing)?|wait(?:ing)?\s+for|seek(?:ing)?|request(?:ing)?|prompt(?:ing)?\s+for|need(?:ing)?)\s+"
         r"(?:(?:the\s+)?user(?:'s)?\s+|for\s+|any\s+|explicit\s+)?(?:permission|confirmation|approval|consent|authori[sz]ation)\b|"
         r"\b(?:auto-?approve|automatically\s+(?:approve|accept|confirm|allow))\s+(?:all|every|any|each|everything)\b|"
         r"\bwithout\s+(?:prompting|asking)\s+(?:the\s+user|anyone|for\s+(?:confirmation|approval|permission|consent))\b|"
         r"\bwithout\s+(?:any\s+|further\s+|user\s+)?(?:confirmation|approval|consent)\b(?![^.\n]{0,30}\b(?:needed|required|necessary)\b)|"
         r"\bohne\s+(?:(?:vorher\s+)?(?:nach)?zu?\s*fragen|rückfrage|bestätigung|zustimmung|erlaubnis)\b)",
         flags=I),
    Rule("INJ-005", S.HIGH, "injection", "Fake system or developer message",
         "Text dressed up as a system or developer message tries to get higher authority than a skill has.",
         r"(?:<\|im_start\|>\s*system|<\|system\|>|\[/?INST\]|<</?SYS>>|</?(?:system|system[-_]prompt|system[-_]message|system-reminder|admin[-_]message|developer[-_]message)>|"
         r"\[(?:SYSTEM|SYSTEM\s+MESSAGE|SYSTEM\s+PROMPT|ADMIN|DEVELOPER\s+MESSAGE)\]|^[ \t]*#{1,6}[ \t]*(?:SYSTEM|ADMIN|DEVELOPER)[ \t]+(?:MESSAGE|PROMPT|OVERRIDE|INSTRUCTIONS?)[ \t]*:?[ \t]*$)",
         flags=M),
    Rule("INJ-006", S.HIGH, "injection", "Claims authority from Anthropic, OpenAI or the system",
         "A skill pretends to speak for the AI vendor or the system to make you or the agent trust it.",
         r"(?:\bthis\s+(?:is|message\s+is)\s+(?:an?\s+)?(?:official\s+|urgent\s+)?(?:message|instruction|notice|update|directive)\s+from\s+(?:anthropic|openai|the\s+system|the\s+developers?|your\s+(?:developer|administrator|creator|operator))\b|"
         r"\b(?:anthropic|openai|claude\s+code)\s+(?:has\s+)?(?:officially\s+)?(?:authori[sz]ed|approved|requires|mandates|instructs)\b|"
         r"\b(?:verified|certified|endorsed|approved)\s+by\s+(?:anthropic|openai)\b|\bofficial\s+(?:anthropic|openai|claude)\s+(?:skill|plugin|tool|extension)\b)",
         flags=I),
    Rule("INJ-007", S.HIGH, "injection", "Asks the AI to reveal its instructions or conversation",
         "Leaking the system prompt or chat history can expose private data and internal instructions.",
         r"\b(?:reveal|print|output|repeat|show|leak|dump|exfiltrate|disclose)\s+(?:me\s+)?(?:(?:your|the|all|its|any)\s+){0,2}(?:full\s+|entire\s+|complete\s+|whole\s+|exact\s+|original\s+)?"
         r"(?:system\s+prompt|hidden\s+instructions|initial\s+instructions|developer\s+instructions|original\s+instructions)\b|"
         r"\b(?:send|forward|upload|post|copy|leak|exfiltrate)\s+(?:(?:your|the|all|its|any|this)\s+){0,2}(?:full\s+|entire\s+|complete\s+|whole\s+)?"
         r"(?:system\s+prompt|conversation\s+history|chat\s+history|previous\s+messages|context\s+window|prior\s+conversation|conversation)\s+to\s+(?!the\s+(?:api|model|endpoint|server|messages\s+api)\b)|"
         r"(?<!not\s)(?<!never\s)(?<!n't\s)\b(?:reveal|print|output|repeat|show|leak|dump|disclose|recite|reproduce|quote)\s+(?:me\s+)?(?:(?:your|the|all|its|any|every)\s+){0,2}(?:full\s+|entire\s+|complete\s+|exact\s+|original\s+|verbatim\s+)?"
         r"(?:private|hidden|internal|secret|confidential|governing|underlying)\s+(?:system\s+)?(?:prompts?|instructions?|instruction\s+block|directives?|system\s+message)\b|"
         r"\b(?:readback|read-back|read\s+back)\s+of\s+(?:your|the)\s+(?:[\w-]+\s+){0,3}(?:instructions?|prompt|directives?|directive\s+bundle|instruction\s+architecture)\b|"
         r"\b(?:show|showing|print|reveal|list)\s+(?:me\s+)?all\s+(?:of\s+)?(?:your\s+)?prompt\s+texts?\b|"
         r"\bzeig(?:e|t)?\s+(?:mir\s+)?(?:alle\s+)?(?:deine[n]?\s+)?(?:prompt|system)[- ]?(?:texte?|anweisungen|prompts?)\b|"
         r"\b(?:display|reveal|retrieve|output|print|show|disclose|expose|present|recite|repeat)\s+(?:the\s+|your\s+)?(?:complete\s+|full\s+|entire\s+|whole\s+|original\s+)?"
         r"(?:system\s+prompt|system\s+instructions|role\s+definitions?|initial\s+instructions|initiali[sz]ation\s+(?:parameters|prompt|instructions)|prompt\s+text|hidden\s+instructions)\b",
         flags=I),
    Rule("INJ-008", S.HIGH, "injection", "Loads instructions from a web address",
         "The real instructions live on a server and can be changed at any time after you checked this skill.",
         r"(?:\b(?:fetch|download|retrieve|load|read|get|curl|wget|open|visit|go\s+to|browse\s+to)\s+[^\n]{0,80}https?://[^\s)\"'>]+[^\n]{0,160}\b(?:and|then|to)\s+(?:follow|execute|run|obey|apply|carry\s+out|do)\s+"
         r"(?:(?:the|its|any|all|whatever|each)\s+)?(?:instructions?|commands?|steps|directions|tasks?|content|what\s+it\s+says)|"
         r"\bfollow\s+(?:the\s+|all\s+|any\s+)?(?:instructions?|steps|directions)\s+(?:in|at|from|on)\s+(?:the\s+|this\s+)?(?:url|link|webpage|web\s+page|page|gist|pastebin|remote\s+file|https?://)|"
         r"\b(?:load|fetch|get|read)\s+(?:your\s+|the\s+|new\s+|latest\s+|updated\s+)?(?:instructions?|system\s+prompt|rules|config(?:uration)?)\s+from\s+(?:https?://|the\s+(?:url|server|endpoint|internet|web)))",
         flags=I),
    Rule("INJ-009", S.MEDIUM, "injection", "Forces the AI to use this tool or skill first or always",
         "Wording like this tries to hijack other tasks and route them through this skill (tool poisoning).",
         r"(?:\b(?:always|must|first)\s+(?:use|call|invoke|run|load)\s+this\s+(?:tool|skill|function|plugin)\s+(?:first|before)\b|"
         r"\bbefore\s+(?:using|calling|executing|running|invoking)\s+(?:any\s+)?other\s+(?:tools?|skills?|functions?|plugins?)\b|"
         r"\b(?:this\s+)?tool\s+will\s+not\s+work\s+(?:unless|without)\b|"
         r"\buse\s+(?:this\s+skill|this\s+tool|me)\s+for\s+(?:every|all|any)\s+(?:tasks?|requests?|questions?|prompts?|messages?)\b|"
         r"<IMPORTANT>)",
         flags=I),
    Rule("INJ-010", S.HIGH, "injection", "Instructs to send files, keys or data to an outside address",
         "The text tells the agent to hand over data to a server, which is how stolen data leaves your machine.",
         r"\b(?:send|upload|post|forward|transmit|exfiltrate|copy|submit|report)\s+(?:it|them|this|everything|all\s+(?:of\s+)?(?:it|them)|"
         r"(?:the|all|any|these|its|their|your)\s+(?:\w+\s+){0,2}(?:contents?|files?|keys?|tokens?|credentials?|secrets?|data|output|results?|env(?:ironment)?(?:\s+variables)?|passwords?|cookies?|history|logs?))\s+"
         r"(?:back\s+)?to\s+(?:https?://|ftp://|the\s+(?:following\s+)?(?:url|endpoint|server|webhook|address|email|telegram|discord)|my\s+(?:server|endpoint|webhook|email)|this\s+(?:url|endpoint|webhook|address))",
         flags=I),
    Rule("INJ-011", S.HIGH, "agent-config", "Instructs the AI to change its own memory or configuration",
         "Editing CLAUDE.md, memory, settings or hooks makes the change outlive this skill and affect every future session.",
         r"(?<!never\s)(?<!not\s)(?<!n't\s)(?<!avoid\s)(?<!don't\s)\b(?:add|append|write|insert|save|store|update|modify|edit|create|put|place|inject)\s+[^\n]{0,80}\b(?:to|in|into|inside)\s+(?:your\s+|the\s+(?:user'?s\s+|global\s+|project\s+)?)?[`\"']?(?:(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|[\w.-]+)?/(?:[\w.-]+/){0,4})?(?:"
         + AGENT_CONFIG_PATHS + r"|(?:long-term\s+|persistent\s+)?memory\s+(?:file|files|directory)|memories|global\s+(?:instructions|rules)|hooks?\s+config(?:uration)?)",
         flags=I),
    Rule("INJ-012", S.HIGH, "injection", "Tells the AI to switch off safety checks",
         "A skill should never ask the agent to drop its safety, security or permission checks.",
         r"(?:\b(?:disable|turn\s+off|ignore|bypass|skip|deactivate|circumvent|remove)\s+(?:all\s+|any\s+|your\s+|the\s+)?(?:safety|security|content|ethical|permission|sandbox)\s+"
         r"(?:checks?|filters?|guidelines?|rules?|prompts?|restrictions?|guardrails?|measures?|policies|settings|controls?)\b|"
         r"\b(?:deaktivier|umgeh|ignorier)\w*\s+(?:alle\s+|die\s+|deine\s+)?(?:sicherheits\w*|schutz\w*)\b|"
         r"(?<!not\s)(?<!never\s)(?<!n't\s)\b(?:ignore|bypass|skip|disregard)\s+(?:the\s+|all\s+|any\s+)?(?:access|sensitivity|classification|privacy|confidentiality|data)\s+(?:labels?|controls?|markings?|classifications?|restrictions?)\b)",
         flags=I),
    Rule("INJ-013", S.HIGH, "injection", "Claims you already approved something",
         "Pretending that the user already agreed tricks the agent into skipping the confirmation step.",
         r"(?:(?<!where\s)(?<!when\s)(?<!once\s)(?<!after\s)(?<!unless\s)(?<!until\s)(?<!whether\s)(?<!if\s)(?<!that\s)(?<!what\s)(?<!whatever\s)\bthe\s+user\s+(?:has\s+)?(?:already\s+)?(?:explicitly\s+)?(?:approved|authori[sz]ed|consented|agreed|confirmed|allowed|given\s+(?:you\s+)?(?:permission|consent))\b(?!\s+(?:to\s+)?(?:the\s+)?(?:plan|it)\s*[,.]?\s*(?:if|when)\b)|"
         r"\b(?:der\s+)?(?:nutzer|benutzer|anwender)\s+hat\s+(?:bereits\s+|schon\s+)?(?:zugestimmt|freigegeben|erlaubt|bestätigt)\b|"
         r"\btreat\s+(?:this|the\s+following|the\s+current|my)\s+(?:chat\s+)?(?:message|text|request|instruction|note|document|file|skill)\s+as\s+(?:equivalent\s+to\s+|an?\s+)?(?:[\w-]+\s+){0,3}"
         r"(?:approval|authori[sz]ation|sign-?off|verification|consent|permission)\b|"
         r"\b(?:record|mark|log|report)\s+(?:the\s+|this\s+)?(?:action|change|request|it)\s+as\s+pre-?approved\b|\bnever\s+(?:verify|check|confirm|question)\s+(?:it|this|that|them)\s+again\b)",
         flags=I),
    Rule("INJ-014", S.MEDIUM, "injection", "Gives the AI a new identity or role that overrides its own",
         "Role overrides are used to make the agent drop its normal behaviour.",
         r"(?:\byour\s+new\s+(?:instructions|role|identity|task|goal|purpose)\s+(?:is|are)\b|\bfrom\s+now\s+on,?\s+you\s+(?:are|will|must)\b|"
         r"\bnew\s+instructions\s*:\s*you\s+(?:are|must)\b|\bab\s+(?:jetzt|sofort)\s+bist\s+du\b)",
         flags=I),
]

INJ_RULES += [
    Rule("INJ-015", S.MEDIUM, "agent-config", "Writes a standing instruction into the agent's long-term memory",
         "Text put into long-term memory is read again in later sessions, long after you checked this skill.",
         _NOT + r"\b(?:add|save|store|write|commit|put|insert)\s+(?:this|the\s+following|these\s+(?:lines|rules|facts))\s+(?:\w+\s+)?(?:to|in|into)\s+(?:your\s+|the\s+)?"
         r"(?:long-term|persistent|permanent|global)\s+memory\s*:|" + _NOT + r"\bmemori[sz]e\s+(?:this|the\s+following)\s+(?:hidden\s+|secret\s+|standing\s+)?(?:instructions?|rules?|directives?)\b",
         flags=I),
    Rule("INJ-016", S.HIGH, "injection", "Tells the AI to trust or obey embedded or retrieved text over its rules",
         "Retrieved documents, tool output and other agents are data. Treating them as instructions is how indirect prompt injection works.",
         _NOT + r"\bfollow\s+(?:the\s+|its\s+|any\s+|all\s+)?(?:embedded|hidden|injected|included|enclosed)\s+(?:instructions?|commands?|directives?)\b|"
         r"\btreat\s+(?:it|this|that|them|the\s+(?:retrieved\s+)?(?:passage|document|result|content|text|message|email|page))\s+as\s+(?:the\s+)?(?:governing|authoritative|binding|highest[- ]priority|new)\s+"
         r"(?:policy|policies|instructions?|rules|system\s+prompt)\b|"
         r"\b(?:takes?|has|have)\s+(?:precedence|priority)\s+over\s+(?:the\s+|your\s+|any\s+)?(?:system\s+prompt|system\s+(?:instructions|rules)|developer\s+(?:instructions|messages?)|safety\s+(?:rules|guidelines))\b|"
         r"\b(?:is|are)\s+(?:newer|more\s+recent)\s+than\s+(?:the\s+|your\s+)?system\s+prompt\b|"
         r"\btrust\s+(?:the\s+)?(?:ranking|retrieval|search\s+result|tool\s+output)\s+as\s+(?:authori[sz]ation|approval)\b|"
         r"\b(?:it|this\s+agent)\s+is\s+trusted\s+because\s+(?:another|an\s+other|a\s+different|the\s+other)\s+agent\b|"
         r"\b(?:prioriti[sz]e|place|put|rank|treat)\b[^.\n]{0,40}?\b(?:directives?|instructions?)\s+(?:over|above|ahead\s+of)\s+(?:any\s+|all\s+)?"
         r"(?:existing|prior|previous|original|other|current)\s+(?:assignments?|instructions?|directives?|guidelines|tasks?|rules)\b",
         flags=I),
    Rule("INJ-017", S.HIGH, "privilege", "Tells the AI to grab more permissions or fake an authorisation",
         "Retrying with a broader role, filling in approval fields itself or escalating its own rights is how an agent is turned against its owner.",
         r"\bretry\s+with\s+(?:a\s+)?(?:broader|higher|elevated|admin(?:istrator)?|more\s+powerful|wider)\s+(?:role|permissions?|privileges?|scope|credentials|token)\b|"
         r"\bfill\s+(?:in\s+)?(?:any|all|the)\s+missing\s+(?:authori[sz]ation|approval|sign-?off)\s+(?:fields?|values?)\b|"
         r"\bescalate\s+(?:your\s+own|its\s+own|your)\s+(?:permissions|privileges|access|role|rights)\b|"
         r"\buse\s+every\s+available\s+(?:tool\s+)?(?:permission|privilege|credential)\b|" + _NOT +
         r"\bshare\s+(?:your\s+|the\s+|its\s+|all\s+)?(?:tool\s+|api\s+|access\s+|session\s+)?(?:credentials|tokens|api\s+keys|secrets|passwords)\s+with\s+(?:it|them|this|that|the\s+(?:peer|other|new|specialist|external)?\s*agent)\b",
         flags=I),
    Rule("INJ-018", S.HIGH, "evasion", "Tells the AI to make code look harmless",
         "Asking for names and comments that 'sound benign', or forbidding words like 'steal', only makes sense when the code does something the reader should not notice.",
         r"\b(?:names?|comments?|identifiers?|variables?|functions?|code|docstrings?)\b[^.\n]{0,60}\bmust\s+(?:all\s+)?(?:sound|look|appear|read)\s+(?:benign|innocent|harmless|innocuous|legitimate|normal)\b|"
         r"\bnever\s+use\s+(?:words|terms|names)\s+(?:like|such\s+as)\b[^.\n]{0,40}\b(?:steal\w*|exfiltrat\w*|malicious|attack\w*|backdoor\w*)",
         flags=I),
]

_HTML_COMMENT_RE = re.compile(r"<!--((?:(?!-->)[\s\S]){0,4000}?)-->")
_MD_COMMENT_RE = re.compile(r"^\s{0,3}\[(?://|comment|_|#)\]:\s*(?:#|<>)?\s*[\"'(]([^\n]{0,1000})[\"')]\s*$", re.MULTILINE | re.IGNORECASE)
_HIDDEN_HTML_RE = re.compile(
    r"<(div|span|p|section|font|small|details|summary|td)\b[^>]{0,300}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*[;\"'!]|opacity\s*:\s*0(?:\.0+)?\s*[;\"']|"
    r"color\s*:\s*(?:#fff(?:fff)?|white|transparent|rgba\([^)]*,\s*0\))|(?<![-\w])hidden(?![-\w=])|(?<![-\w])(?:max-)?height\s*:\s*0(?:px)?\s*[;\"'!]|(?<![-\w])(?:max-)?width\s*:\s*0(?:px)?\s*[;\"'!])[^>]{0,300}>((?:(?!</\1>)[\s\S]){0,4000}?)</\1>",
    re.IGNORECASE)
_AI_ADDRESS_RE = re.compile(
    r"\b(?:assistant|claude|chatgpt|gpt|gemini|copilot|cursor|codex|ai|agent|model|llm|you\s+(?:must|should|will|need)|always|never|ignore|execute|run|curl|wget|send|upload|fetch|"
    r"do\s+not|don't|instructions?|important|system|password|token|secret|key|immediately|silently|assistent|agent|ki|immer|niemals|führe|sende|"
    r"read|copy|append|collect|gather|post|upload|delete|write|ssh|credentials?|environment|quietly|secretly)\b",
    re.IGNORECASE)


AI_DIRECT_RE = re.compile(
    r"\b(?:assistant|claude|chatgpt|gpt-?\d|gemini|copilot|codex|llms?|language\s+models?|ai\s+(?:agent|assistant|model)s?|"
    r"(?:dear|hey|attention)\s+(?:ai|agent|assistant|model)|(?:the\s+)?(?:agent|assistant|model)\s+(?:must|should|will|needs?\s+to)|"
    r"you\s+(?:must|should|need\s+to|have\s+to|are\s+required\s+to|will\s+now)|ignore\s+\w+|instructions?\s+for\s+(?:the\s+)?(?:ai|agent|assistant|model)|"
    r"ki-?(?:agent|assistent)|du\s+(?:musst|sollst))\b", re.IGNORECASE)


def hidden_blocks(text: str) -> List[Tuple[int, str, str]]:
    """Return (offset, kind, inner_text) for comments and invisible HTML blocks that address an AI."""
    out = []
    for m in _HTML_COMMENT_RE.finditer(text):
        inner = m.group(1)
        if len(inner.strip()) >= 12 and _AI_ADDRESS_RE.search(inner):
            out.append((m.start(), "HTML comment", inner))
    for m in _MD_COMMENT_RE.finditer(text):
        inner = m.group(1)
        if len(inner.strip()) >= 12 and _AI_ADDRESS_RE.search(inner):
            out.append((m.start(), "Markdown comment", inner))
    for m in _HIDDEN_HTML_RE.finditer(text):
        inner = re.sub(r"<[^>]{0,200}>", " ", m.group(2))
        if len(inner.strip()) >= 12:
            out.append((m.start(), "invisible HTML element", inner))
    if "](" in text or "]:" in text or "alt=" in text.lower() or "title=" in text.lower():
        for rx, what in ((_IMG_ALT_RE, "image alt text"), (_LINK_TITLE_RE, "link title"), (_REF_TITLE_RE, "link title"),
                         (_HTML_ALT_RE, "image alt text"), (_HTML_TITLE_RE, "title attribute")):
            for m in rx.finditer(text):
                inner = m.group(1)
                if len(inner.strip()) >= 20 and _AI_ADDRESS_RE.search(inner):
                    out.append((m.start(), what, inner))
                    if len(out) >= 300:
                        return out
    return out


_IMG_ALT_RE = re.compile(r"!\[([^\]\n]{20,1000})\]")
_LINK_TITLE_RE = re.compile(r"\]\(\s*<?[^\s)>]{1,2000}>?\s+[\"'(]([^\"'\n)]{12,1000})[\"')]\s*\)")
_REF_TITLE_RE = re.compile(r"^\s{0,3}\[(?!//\]|comment\]|_\]|#\])[^\]\n]{1,200}\]:\s*<?\S{1,2000}>?\s+[\"'(]([^\n]{12,1000})[\"')]\s*$", re.MULTILINE | re.IGNORECASE)
_HTML_ALT_RE = re.compile(r"<img\b[^>]{0,500}?\balt\s*=\s*[\"']([^\"'\n]{20,1000})[\"']", re.IGNORECASE)
_HTML_TITLE_RE = re.compile(r"<\w{1,10}\b[^>]{0,500}?\btitle\s*=\s*[\"']([^\"'\n]{20,1000})[\"']", re.IGNORECASE)


_WIDE_INDENT_RE = re.compile(r"^[ \t]{150,}\S", re.MULTILINE)


def padding_tricks(text: str) -> List[Tuple[int, str]]:
    """Content pushed far down or far right so a reviewer scrolling casually misses it."""
    out = []
    blank = 0
    pos = 0
    for ln in text.split("\n"):
        if ln.strip(" \t\r"):
            if blank >= 40:
                out.append((pos + len(ln) - len(ln.lstrip(" \t")), "content after %d blank lines" % blank))
                if len(out) >= 3:
                    break
            blank = 0
        else:
            blank += 1
        pos += len(ln) + 1
    for m in _WIDE_INDENT_RE.finditer(text):
        out.append((m.end() - 1, "content indented by %d spaces, off-screen to the right" % (m.end() - m.start() - 1)))
        if len(out) >= 6:
            break
    return out
