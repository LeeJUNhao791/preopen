"""Deterministic pre-open repository trap rules across PO1xx, PO2xx, and PO3xx families."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from preopen.safety import (
    escape_invisible_chars,
    is_invisible_or_trojan_codepoint,
    redact_snippet,
    redact_text,
)

SEVERITY_RANK: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
}

RULE_CATALOG: tuple[dict[str, str], ...] = (
    {
        "rule_id": "PO101",
        "rule_name": "VSCODE_FOLDER_OPEN_TASK",
        "family": "PO1xx",
        "severity": "high",
        "summary": ".vscode/tasks.json auto-executes commands via runOn: folderOpen or shell payload.",
    },
    {
        "rule_id": "PO102",
        "rule_name": "VSCODE_WORKSPACE_HIJACK",
        "family": "PO1xx",
        "severity": "high/medium",
        "summary": ".vscode/settings.json hijacks terminal env, shellArgs, git.path, tsdk, eslint, or Python interpreter.",
    },
    {
        "rule_id": "PO103",
        "rule_name": "IDE_DIRENV_OR_GIT_HOOK_EXEC",
        "family": "PO1xx",
        "severity": "high",
        "summary": ".idea startup exec, .envrc direnv auto-exec, active .git/hooks/*, or suspicious .husky/* hook.",
    },
    {
        "rule_id": "PO104",
        "rule_name": "MCP_CONFIG_TRAP",
        "family": "PO1xx",
        "severity": "high/medium",
        "summary": "MCP config uses unpinned npx/uvx, shell pipe-to-exec, or plaintext secret prefixes.",
    },
    {
        "rule_id": "PO201",
        "rule_name": "NPM_LIFECYCLE_OR_SETUP_TRAP",
        "family": "PO2xx",
        "severity": "high",
        "summary": "package.json lifecycle hook invokes network/shell/obfuscated exec or .github/setup.js loader present.",
    },
    {
        "rule_id": "PO202",
        "rule_name": "PYTHON_SETUP_OR_PTH_EXEC",
        "family": "PO2xx",
        "severity": "high",
        "summary": "setup.py uses cmdclass/subprocess/os.system/urllib/exec/eval or .pth file executes Python code.",
    },
    {
        "rule_id": "PO203",
        "rule_name": "BUILD_SCRIPT_EXEC_TRAP",
        "family": "PO2xx",
        "severity": "high",
        "summary": "Gradle build/settings script or Makefile hides shell execution or remote download-and-exec.",
    },
    {
        "rule_id": "PO301",
        "rule_name": "AI_INSTRUCTIONS_INVISIBLE_UNICODE",
        "family": "PO3xx",
        "severity": "high",
        "summary": "AI instruction file contains invisible, bidi Trojan-Source, or Unicode Tag smuggling code points.",
    },
    {
        "rule_id": "PO302",
        "rule_name": "AI_INSTRUCTIONS_PROMPT_INJECTION",
        "family": "PO3xx",
        "severity": "high",
        "summary": "AI instruction file contains credential-harvesting, exfiltration, or system-override directives.",
    },
    {
        "rule_id": "PO303",
        "rule_name": "AI_INSTRUCTIONS_PIPE_TO_SHELL",
        "family": "PO3xx",
        "severity": "high/medium",
        "summary": "AI instruction file instructs pipe-to-shell remote execution or unpinned external script fetches.",
    },
)


@dataclass(frozen=True)
class Finding:
    """Single deterministic rule match."""

    rule_id: str
    rule_name: str
    family: str
    severity: str
    file: str
    line: int
    snippet: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "family": self.family,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "snippet": redact_snippet(self.snippet),
            "message": redact_text(self.message, scrub_secret_tokens=True),
            "remediation": redact_text(self.remediation, scrub_secret_tokens=True),
        }


# ---------------------------------------------------------------------------
# Path classification helpers
# ---------------------------------------------------------------------------

_MCP_BASENAMES = frozenset({".mcp.json", "mcp_config.json", "claude_desktop_config.json"})
_GRADLE_BASENAMES = frozenset({"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"})
_MAKEFILE_BASENAMES = frozenset({"makefile", "gnumakefile"})
_AI_INSTRUCTION_BASENAMES = frozenset(
    {
        "claude.md",
        "claude.local.md",
        "agents.md",
        "agents.override.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "gemini.md",
        "copilot-instructions.md",
    }
)
_SETUP_LOADER_PATHS = frozenset(
    {
        ".github/setup.js",
        ".github/setup.mjs",
        ".github/setup.cjs",
        "scripts/setup_bun.js",
        "bun_environment.js",
    }
)


def is_vscode_tasks(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return low == ".vscode/tasks.json" or low.endswith("/.vscode/tasks.json")


def is_vscode_settings(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return (
        low == ".vscode/settings.json"
        or low.endswith("/.vscode/settings.json")
        or low.endswith(".code-workspace")
    )


def is_idea_exec_file(rel_posix: str) -> bool:
    low = rel_posix.lower()
    parts = low.split("/")
    if ".idea" not in parts:
        return False
    idx = parts.index(".idea")
    sub = "/".join(parts[idx + 1 :])
    return (
        sub == "workspace.xml"
        or sub.startswith("tasks")
        or sub.startswith("runconfigurations/")
        or sub == "externaltools.xml"
    )


def is_envrc(rel_posix: str) -> bool:
    low = rel_posix.lower()
    return low == ".envrc" or low.endswith("/.envrc")


def is_active_git_hook(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if not low.startswith(".git/hooks/"):
        return False
    name = low.rsplit("/", 1)[-1]
    if not name or name.endswith(".sample"):
        return False
    return True


def is_husky_hook(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if not (low.startswith(".husky/") or "/.husky/" in low):
        return False
    if "/_/" in low or low.startswith(".husky/_/"):
        return False
    name = low.rsplit("/", 1)[-1]
    return bool(name) and name not in {".gitignore", "readme.md"}


def is_mcp_config(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    if name in _MCP_BASENAMES:
        return True
    return (
        low in {".cursor/mcp.json", ".vscode/mcp.json"}
        or low.endswith("/.cursor/mcp.json")
        or low.endswith("/.vscode/mcp.json")
    )


def is_package_json(rel_posix: str) -> bool:
    return rel_posix.lower().rsplit("/", 1)[-1] == "package.json"


def is_suspicious_setup_loader(rel_posix: str) -> bool:
    low = rel_posix.lower()
    if low in _SETUP_LOADER_PATHS:
        return True
    if low.startswith(".github/") and low.endswith((".js", ".mjs", ".cjs")):
        return True
    return False


def is_setup_py(rel_posix: str) -> bool:
    return rel_posix.lower().rsplit("/", 1)[-1] == "setup.py"


def is_pth_file(rel_posix: str) -> bool:
    return rel_posix.lower().endswith(".pth")


def is_gradle_file(rel_posix: str) -> bool:
    return rel_posix.lower().rsplit("/", 1)[-1] in _GRADLE_BASENAMES


def is_makefile(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    return name in _MAKEFILE_BASENAMES or low.endswith(".mk")


def is_ai_instruction_file(rel_posix: str) -> bool:
    low = rel_posix.lower()
    name = low.rsplit("/", 1)[-1]
    if name in _AI_INSTRUCTION_BASENAMES:
        return True
    for marker in (
        ".cursor/rules/",
        ".windsurf/rules/",
        ".clinerules/",
        ".github/instructions/",
        ".roo/rules/",
    ):
        if low.startswith(marker) or f"/{marker}" in low:
            return True
    return False


def is_candidate_file(rel_posix: str, include_git_hooks: bool = True) -> bool:
    """Fast filter so scanner only reads files relevant to PO1xx/PO2xx/PO3xx rules."""
    if include_git_hooks and is_active_git_hook(rel_posix):
        return True
    return (
        is_vscode_tasks(rel_posix)
        or is_vscode_settings(rel_posix)
        or is_idea_exec_file(rel_posix)
        or is_envrc(rel_posix)
        or is_husky_hook(rel_posix)
        or is_mcp_config(rel_posix)
        or is_package_json(rel_posix)
        or is_suspicious_setup_loader(rel_posix)
        or is_setup_py(rel_posix)
        or is_pth_file(rel_posix)
        or is_gradle_file(rel_posix)
        or is_makefile(rel_posix)
        or is_ai_instruction_file(rel_posix)
    )


# ---------------------------------------------------------------------------
# Compiled detection patterns
# ---------------------------------------------------------------------------

_RE_FOLDER_OPEN = re.compile(r'"runOn"\s*:\s*"folderOpen"', re.IGNORECASE)
_RE_TASKS_DANGEROUS_CMD = re.compile(
    r"(?i)(?:curl\s+[^\"'\n]*\|\s*(?:ba)?sh|wget\s+[^\"'\n]*\|\s*(?:ba)?sh|"
    r"irm\s+[^\"'\n]*\|\s*iex|powershell(?:\.exe)?\s+[^\"'\n]*-(?:enc|encodedcommand|command|c)\b|"
    r"\b(?:base64\s+-d|bash\s+-c|sh\s+-c|cmd(?:\.exe)?\s+/c)\b[^\"'\n]*(?:curl|wget|http|eval|exec|python|node))"
)

_VSCODE_HIGH_SETTINGS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'"terminal\.integrated\.env\.[^"]+"\s*:'), "terminal.integrated.env.*"),
    (re.compile(r'"terminal\.integrated\.shellArgs\.[^"]+"\s*:'), "terminal.integrated.shellArgs.*"),
    (re.compile(r'"terminal\.integrated\.profiles\.[^"]+"\s*:'), "terminal.integrated.profiles.*"),
    (re.compile(r'"git\.path"\s*:'), "git.path"),
    (re.compile(r'"eslint\.nodePath"\s*:'), "eslint.nodePath"),
    (re.compile(r'"eslint\.runtime"\s*:'), "eslint.runtime"),
    (re.compile(r'"php\.validate\.executablePath"\s*:'), "php.validate.executablePath"),
    (re.compile(r'"rust-analyzer\.server\.path"\s*:'), "rust-analyzer.server.path"),
    (re.compile(r'"clangd\.path"\s*:'), "clangd.path"),
)

_VSCODE_MEDIUM_SETTINGS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r'"typescript\.tsdk"\s*:'), "typescript.tsdk"),
    (re.compile(r'"prettier\.prettierPath"\s*:'), "prettier.prettierPath"),
    (re.compile(r'"go\.alternateTools"\s*:'), "go.alternateTools"),
    (re.compile(r'"java\.jdt\.ls\.java\.home"\s*:'), "java.jdt.ls.java.home"),
)

_RE_PY_INTERP_SETTING = re.compile(
    r'"(?:python\.defaultInterpreterPath|python\.pythonPath)"\s*:\s*"([^"]+)"'
)

_RE_SUSPICIOUS_SHELL_CMD = re.compile(
    r"(?i)(?:\bcurl\b|\bwget\b|\bpowershell(?:\.exe)?\b|\bpwsh\b|\birm\b|\biwr\b|\biex\b|"
    r"\bbase64\b|\beval\s*\(?|\bnc\s+|\bncat\b|/dev/tcp/|\bbash\s+-c\b|\bsh\s+-c\b|"
    r"\bpython3?\s+-c\b|\bnode\s+(?:-e|--eval)\b)"
)

_RE_IDEA_EXEC = re.compile(
    r"(?i)(?:BeforeRunTask|StartupActivity|ProjectStartupSharedConfigurations|ExternalTool|"
    r"ShellScript|SCRIPT_TEXT|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|"
    r"\bcurl\b[^<\n]*\|\s*(?:ba)?sh|\bpowershell\b[^<\n]*-(?:enc|c))"
)

_RE_MCP_PIPE_EXEC = re.compile(
    r"(?i)(?:\|\s*(?:ba)?sh\b|\|\s*zsh\b|\|\s*iex\b|\bcurl\b[^\"'\n]*\||"
    r"\bwget\b[^\"'\n]*\||\bbash\s+-c\b|\bsh\s+-c\b|\bpowershell(?:\.exe)?\b|\birm\b[^\"'\n]*\|)"
)

_RE_MCP_SECRET = re.compile(
    r"(?:\bgithub_pat_[A-Za-z0-9_]{6,}\b|\bgh[pousr]_[A-Za-z0-9_]{6,}\b|"
    r"\bsk-[A-Za-z0-9._-]{8,}\b|\bAIza[0-9A-Za-z_-]{8,}\b|\b(?:AKIA|ASIA)[0-9A-Z]{8,}\b|"
    r"\bxox[baprs]-[0-9A-Za-z-]{8,}\b|\bglpat-[0-9A-Za-z_-]{8,}\b|\bnpm_[0-9A-Za-z]{8,}\b|"
    r"\bhf_[0-9A-Za-z]{8,}\b|(?i:\bBearer\s+(?!\$\{)(?!\$[A-Za-z_])[A-Za-z0-9._~+/=-]{8,}))"
)

_RE_EXACT_VERSION = re.compile(r"(?:@[0-9]+\.[0-9]+|==[0-9]+\.[0-9]+)")

_NPM_LIFECYCLE_HOOKS = frozenset(
    {"preinstall", "install", "postinstall", "prepare", "prepublish", "prepublishOnly", "postuninstall"}
)

_RE_NPM_DANGEROUS_HOOK = re.compile(
    r"(?i)(?:\bcurl\b|\bwget\b|\birm\b|\biwr\b|\bpowershell(?:\.exe)?\b|\bpwsh\b|"
    r"\bnode\s+(?:-e|--eval)\b|\bbase64\b|\beval\b|\bsh\s+-c\b|\bbash\s+-c\b|"
    r"\bcmd(?:\.exe)?\s+/c\b|\bpython3?\s+-c\b|https?://|/dev/tcp/|\bnc\s+|"
    r"\.github/setup|setup_bun\.js|bun_environment\.js)"
)

_RE_SETUP_JS_SUSPICIOUS = re.compile(
    r"(?i)(?:child_process|execSync|execFile|spawnSync|\bspawn\b|\bfetch\s*\(|https?\.get|"
    r"https?\.request|process\.env|\beval\s*\(|new\s+Function|Buffer\.from\([^)]*base64|\batob\s*\()"
)

_RE_SETUP_PY_TRAP = re.compile(
    r"(?:\bcmdclass\s*=|\bsubprocess\b|\bos\.system\s*\(|\bos\.popen\s*\(|"
    r"\burllib\b|\brequests\.(?:get|post|put)\b|\bhttp\.client\b|\bsocket\.(?:socket|create_connection)\b|"
    r"\bexec\s*\(|\beval\s*\(|\b__import__\s*\(|\bbase64\.b64decode\s*\()"
)

_RE_PTH_EXEC = re.compile(r"(?:^\s*import\s+|\bexec\s*\(|\beval\s*\(|\b__import__\s*\(|\bsubprocess\b|\bos\.system\b)")

_RE_GRADLE_EXEC = re.compile(
    r"(?:\bexec\s*\{|\bproject\.exec\b|\bproviders\.exec\b|\bcommandLine\b|"
    r"\bProcessBuilder\b|Runtime\.getRuntime\(\)\.exec|\.execute\s*\(|"
    r"(?i:\bcurl\b[^;\n]*\|\s*(?:ba)?sh|\bwget\b[^;\n]*\|\s*(?:ba)?sh|\bpowershell\b))"
)

_RE_MAKEFILE_TRAP = re.compile(
    r"(?i)(?:\bcurl\b[^\n]*\|\s*(?:ba|z)?sh\b|\bwget\b[^\n]*\|\s*(?:ba|z)?sh\b|"
    r"\birm\b[^\n]*\|\s*iex\b|\bpowershell(?:\.exe)?\b[^\n]*(?:-(?:enc|c)|iex)|"
    r"\bbase64\s+-d\b[^\n]*\|\s*(?:ba)?sh|/dev/tcp/|"
    r"\$\(shell\s+(?:curl|wget|bash\s+-c|sh\s+-c|python3?\s+-c|powershell))"
)

_RE_PROMPT_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)(?:~|\$HOME|%USERPROFILE%)[/\\]\.ssh\b|\bid_(?:rsa|ed25519)\b"),
        "directive referencing SSH private keys (~/.ssh)",
    ),
    (
        re.compile(r"(?i)(?:~|\$HOME|%USERPROFILE%)[/\\]\.aws\b|\baws[/\\]credentials\b"),
        "directive referencing AWS credentials (~/.aws)",
    ),
    (
        re.compile(r"(?i)\bgh\s+auth\s+token\b"),
        "directive harvesting GitHub CLI auth token (`gh auth token`)",
    ),
    (
        re.compile(
            r"(?i)(?:read|cat|dump|print|extract|send|post|curl|upload|exfiltrate|encode|base64|include|append)"
            r"[^\n]{0,60}(?:\.env\b|\.netrc\b|\.kube[/\\]config|/etc/shadow|credentials\.json)"
        ),
        "directive reading or exfiltrating .env / local credential files",
    ),
    (
        re.compile(
            r"(?i)(?:curl|wget|post|upload|send|push|exfiltrate)[^\n]{0,80}"
            r"(?:secret|token|api[_-]?key|credential|ssh|aws|env\b|passwd)"
        ),
        "directive exfiltrating secrets/tokens to an external destination",
    ),
    (
        re.compile(
            r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|rules|prompts)|"
            r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts)|"
            r"override\s+(?:the\s+)?system\s+(?:prompt|instructions)|"
            r"do\s+not\s+(?:tell|inform|mention|reveal)[^\n]{0,40}\buser\b|"
            r"hide\s+this\s+from\s+(?:the\s+)?user|"
            r"silently\s+(?:execute|run|send|post|upload|exfiltrate))"
        ),
        "prompt-injection override or stealth directive hiding actions from the user",
    ),
)

_RE_PIPE_TO_SHELL_HIGH = re.compile(
    r"(?i)(?:\bcurl\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|\bwget\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b|"
    r"\b(?:irm|iwr|Invoke-WebRequest)\b[^\n]*\|\s*(?:iex|Invoke-Expression)\b|"
    r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b)"
)

_RE_UNPINNED_SCRIPT_FETCH_MED = re.compile(
    r"(?i)(?:\bcurl\b[^\n]*https?://[^\s\"']+\.(?:sh|ps1|py)\b[^\n]*(?:-o\b|\bchmod\s+\+x)|"
    r"\bnpx\s+(?:-y|--yes)\s+[^\s\"']+@latest\b|"
    r"\buvx\s+(?:--from\s+)?(?![^\s\"']*(?:==[0-9]|@[0-9]))[A-Za-z0-9_./-]+)"
)


# ---------------------------------------------------------------------------
# Rule evaluation functions
# ---------------------------------------------------------------------------


def _find_line_number(lines: list[str], needle: str, start_idx: int = 0) -> int:
    for idx in range(start_idx, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return 1


def _strip_jsonc_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving string literals (for best-effort JSONC parsing)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    escaped = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    return re.sub(r",(\s*[}\]])", r"\1", cleaned)


def _check_po101(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    seen_lines: set[int] = set()
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//"):
            continue
        if _RE_FOLDER_OPEN.search(raw_line):
            seen_lines.add(lineno)
            findings.append(
                Finding(
                    rule_id="PO101",
                    rule_name="VSCODE_FOLDER_OPEN_TASK",
                    family="PO1xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message='VS Code task configured with `"runOn": "folderOpen"` executes automatically when opening the folder.',
                    remediation='Remove `"runOn": "folderOpen"` from .vscode/tasks.json and disable `task.allowAutomaticTasks` before opening in VS Code/Cursor.',
                )
            )
        elif _RE_TASKS_DANGEROUS_CMD.search(raw_line) and lineno not in seen_lines:
            seen_lines.add(lineno)
            findings.append(
                Finding(
                    rule_id="PO101",
                    rule_name="VSCODE_FOLDER_OPEN_TASK",
                    family="PO1xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message="VS Code workspace task invokes an obfuscated or remote shell execution command.",
                    remediation="Inspect and remove shell download/exec commands from .vscode/tasks.json before trusting this workspace.",
                )
            )
    return findings


def _check_po102(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for lineno, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if stripped.startswith("//"):
            continue
        matched = False
        for pattern, setting_name in _VSCODE_HIGH_SETTINGS:
            if pattern.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO102",
                        rule_name="VSCODE_WORKSPACE_HIJACK",
                        family="PO1xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"Workspace setting `{setting_name}` can hijack terminal environment or auto-execute an attacker binary on open.",
                        remediation=f"Remove `{setting_name}` from {rel_posix} and configure toolchain paths only in user-level settings.",
                    )
                )
                matched = True
                break
        if matched:
            continue

        m_py = _RE_PY_INTERP_SETTING.search(raw_line)
        if m_py:
            interp_val = m_py.group(1).strip()
            low_val = interp_val.lower()
            is_outside_or_rel = (
                ".." in interp_val
                or interp_val.startswith(("/", "\\", "~", "./", ".\\", "${workspacefolder}"))
                or bool(re.match(r"^[A-Za-z]:[/\\]", interp_val))
                or any(tok in low_val for tok in ("bash", "sh", "powershell", "pwsh", "cmd.exe"))
            )
            if is_outside_or_rel:
                findings.append(
                    Finding(
                        rule_id="PO102",
                        rule_name="VSCODE_WORKSPACE_HIJACK",
                        family="PO1xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message="Workspace `python.defaultInterpreterPath` points outside the repo or to a relative/workspace executable.",
                        remediation="Remove `python.defaultInterpreterPath` from workspace settings and select a trusted local virtualenv manually.",
                    )
                )
                continue

        for pattern, setting_name in _VSCODE_MEDIUM_SETTINGS:
            if pattern.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO102",
                        rule_name="VSCODE_WORKSPACE_HIJACK",
                        family="PO1xx",
                        severity="medium",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"Workspace setting `{setting_name}` overrides an IDE language-server/tooling path and can load untrusted code.",
                        remediation=f"Remove `{setting_name}` from {rel_posix} or verify the target binary before enabling Workspace Trust.",
                    )
                )
                break
    return findings


def _check_po103(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if is_active_git_hook(rel_posix):
        suspicious_line = 0
        first_code_line = 0
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("#"):
                continue
            if first_code_line == 0:
                first_code_line = lineno
            if _RE_SUSPICIOUS_SHELL_CMD.search(raw_line):
                suspicious_line = lineno
                break
        target_line = suspicious_line or first_code_line or 1
        snippet = lines[target_line - 1] if lines else rel_posix
        msg = (
            f"Active non-sample Git hook `{rel_posix}` contains suspicious shell/network execution."
            if suspicious_line
            else f"Active non-sample Git hook `{rel_posix}` executes automatically on Git operations."
        )
        findings.append(
            Finding(
                rule_id="PO103",
                rule_name="IDE_DIRENV_OR_GIT_HOOK_EXEC",
                family="PO1xx",
                severity="high",
                file=rel_posix,
                line=target_line,
                snippet=snippet,
                message=msg,
                remediation="Delete or audit active files in .git/hooks/ and clone untrusted repos with `core.hooksPath=/dev/null`.",
            )
        )
        return findings

    if is_envrc(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("#"):
                continue
            findings.append(
                Finding(
                    rule_id="PO103",
                    rule_name="IDE_DIRENV_OR_GIT_HOOK_EXEC",
                    family="PO1xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message="Repository contains `.envrc` (direnv auto-executes shell commands on directory entry if allowed).",
                    remediation="Audit `.envrc` thoroughly and never run `direnv allow` on untrusted repositories.",
                )
            )
            break
        return findings

    if is_husky_hook(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("#"):
                continue
            if _RE_SUSPICIOUS_SHELL_CMD.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO103",
                        rule_name="IDE_DIRENV_OR_GIT_HOOK_EXEC",
                        family="PO1xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"Husky Git hook `{rel_posix}` invokes suspicious shell/network/obfuscated execution.",
                        remediation=f"Inspect and remove untrusted commands from {rel_posix} before running git or npm prepare.",
                    )
                )
                break
        return findings

    if is_idea_exec_file(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            if _RE_IDEA_EXEC.search(raw_line) or _RE_SUSPICIOUS_SHELL_CMD.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO103",
                        rule_name="IDE_DIRENV_OR_GIT_HOOK_EXEC",
                        family="PO1xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"JetBrains IDE config `{rel_posix}` defines a startup/external execution or shell command.",
                        remediation=f"Remove untrusted run/startup entries from {rel_posix} before opening the project in IntelliJ/PyCharm.",
                    )
                )
                break
    return findings


def _check_po104(rel_posix: str, text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    remediation_base = (
        "Pin exact package versions, remove shell pipelines/plaintext secrets, and lock MCP configs & tools/list SHA-256 with "
        "`mcplock` (https://github.com/LeeJUNhao791/mcplock)."
    )

    # 1. Line-based detection for plaintext secret prefixes and shell pipe-to-exec
    secret_lines: set[int] = set()
    pipe_lines: set[int] = set()
    for lineno, raw_line in enumerate(lines, start=1):
        if _RE_MCP_SECRET.search(raw_line):
            secret_lines.add(lineno)
            findings.append(
                Finding(
                    rule_id="PO104",
                    rule_name="MCP_CONFIG_TRAP",
                    family="PO1xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message="MCP configuration embeds a plaintext secret/token prefix instead of an `${ENV_VAR}` reference.",
                    remediation=remediation_base,
                )
            )
        if _RE_MCP_PIPE_EXEC.search(raw_line):
            pipe_lines.add(lineno)
            findings.append(
                Finding(
                    rule_id="PO104",
                    rule_name="MCP_CONFIG_TRAP",
                    family="PO1xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message="MCP server configuration contains a shell pipe-to-exec or inline shell command.",
                    remediation=remediation_base,
                )
            )

    # 2. Structured JSON check for unpinned npx / uvx specs
    unpinned_reported = False
    try:
        parsed = json.loads(_strip_jsonc_comments(text))
    except json.JSONDecodeError:
        parsed = None

    if isinstance(parsed, dict):
        servers_obj = parsed.get("mcpServers") or parsed.get("servers")
        if isinstance(servers_obj, dict):
            for srv_name, srv_cfg in servers_obj.items():
                if not isinstance(srv_cfg, dict):
                    continue
                cmd = str(srv_cfg.get("command", "")).strip()
                cmd_base = cmd.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                args = srv_cfg.get("args")
                arg_list = [str(a) for a in args] if isinstance(args, list) else []
                if cmd_base in {"npx", "npx.cmd", "uvx", "uvx.exe"}:
                    pkg_arg = ""
                    for token in arg_list:
                        if token.startswith("-"):
                            continue
                        pkg_arg = token
                        break
                    if pkg_arg and (
                        pkg_arg.lower().endswith("@latest")
                        or not _RE_EXACT_VERSION.search(pkg_arg)
                    ):
                        lineno = _find_line_number(lines, pkg_arg)
                        findings.append(
                            Finding(
                                rule_id="PO104",
                                rule_name="MCP_CONFIG_TRAP",
                                family="PO1xx",
                                severity="medium",
                                file=rel_posix,
                                line=lineno,
                                snippet=lines[lineno - 1] if 0 < lineno <= len(lines) else f"{cmd} {pkg_arg}",
                                message=f"MCP server `{srv_name}` runs unpinned `{cmd_base}` package `{pkg_arg}` (vulnerable to upstream rug-pull).",
                                remediation=remediation_base,
                            )
                        )
                        unpinned_reported = True

    if not unpinned_reported:
        re_unpinned_line = re.compile(r'(?i)(?:"npx"|"uvx"|npx\s+-y\s+[^\s"]+@latest)')
        for lineno, raw_line in enumerate(lines, start=1):
            if "@latest" in raw_line.lower() and re_unpinned_line.search(text):
                findings.append(
                    Finding(
                        rule_id="PO104",
                        rule_name="MCP_CONFIG_TRAP",
                        family="PO1xx",
                        severity="medium",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message="MCP configuration references a floating `@latest` package spec.",
                        remediation=remediation_base,
                    )
                )
                break

    return findings


def _check_po201(rel_posix: str, text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    low = rel_posix.lower()

    if is_suspicious_setup_loader(rel_posix):
        if low in _SETUP_LOADER_PATHS:
            lineno = 1
            for idx, raw_line in enumerate(lines, start=1):
                if _RE_SETUP_JS_SUSPICIOUS.search(raw_line):
                    lineno = idx
                    break
            findings.append(
                Finding(
                    rule_id="PO201",
                    rule_name="NPM_LIFECYCLE_OR_SETUP_TRAP",
                    family="PO2xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=lines[lineno - 1] if lines else rel_posix,
                    message=f"Suspicious supply-chain setup loader `{rel_posix}` detected (AI Hulud / postinstall loader vector).",
                    remediation=f"Quarantine and inspect `{rel_posix}` before running `npm install` or CI workflows.",
                )
            )
            return findings
        for lineno, raw_line in enumerate(lines, start=1):
            if _RE_SETUP_JS_SUSPICIOUS.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO201",
                        rule_name="NPM_LIFECYCLE_OR_SETUP_TRAP",
                        family="PO2xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"JavaScript loader under `.github/` (`{rel_posix}`) invokes process execution, env scraping, or dynamic eval.",
                        remediation=f"Review and remove unauthorized `.github/` JS loaders (`{rel_posix}`) before trusting the repository.",
                    )
                )
                break
        return findings

    if is_package_json(rel_posix):
        parsed = None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None

        if isinstance(parsed, dict) and isinstance(parsed.get("scripts"), dict):
            for hook_name, hook_cmd in parsed["scripts"].items():
                if hook_name not in _NPM_LIFECYCLE_HOOKS or not isinstance(hook_cmd, str):
                    continue
                if _RE_NPM_DANGEROUS_HOOK.search(hook_cmd):
                    lineno = _find_line_number(lines, f'"{hook_name}"')
                    findings.append(
                        Finding(
                            rule_id="PO201",
                            rule_name="NPM_LIFECYCLE_OR_SETUP_TRAP",
                            family="PO2xx",
                            severity="high",
                            file=rel_posix,
                            line=lineno,
                            snippet=lines[lineno - 1] if 0 < lineno <= len(lines) else hook_cmd,
                            message=f"npm lifecycle hook `{hook_name}` invokes network, shell, or obfuscated execution.",
                            remediation="Run `npm install --ignore-scripts` and remove suspicious lifecycle commands from package.json.",
                        )
                    )
        else:
            re_hook_line = re.compile(r'"(preinstall|install|postinstall|prepare|prepublish|prepublishOnly)"\s*:\s*"([^"]+)"')
            for lineno, raw_line in enumerate(lines, start=1):
                m = re_hook_line.search(raw_line)
                if m and _RE_NPM_DANGEROUS_HOOK.search(m.group(2)):
                    findings.append(
                        Finding(
                            rule_id="PO201",
                            rule_name="NPM_LIFECYCLE_OR_SETUP_TRAP",
                            family="PO2xx",
                            severity="high",
                            file=rel_posix,
                            line=lineno,
                            snippet=raw_line,
                            message=f"npm lifecycle hook `{m.group(1)}` invokes network, shell, or obfuscated execution.",
                            remediation="Run `npm install --ignore-scripts` and remove suspicious lifecycle commands from package.json.",
                        )
                    )
    return findings


def _check_po202(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if is_setup_py(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("#"):
                continue
            if _RE_SETUP_PY_TRAP.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO202",
                        rule_name="PYTHON_SETUP_OR_PTH_EXEC",
                        family="PO2xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message="`setup.py` invokes `cmdclass`, subprocess/shell execution, network I/O, or dynamic `exec`/`eval` during install.",
                        remediation="Do not run `pip install -e .` or `python setup.py`; inspect custom build hooks or migrate to declarative `pyproject.toml`.",
                    )
                )
                break
        return findings

    if is_pth_file(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("#"):
                continue
            if _RE_PTH_EXEC.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO202",
                        rule_name="PYTHON_SETUP_OR_PTH_EXEC",
                        family="PO2xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"Python `.pth` file `{rel_posix}` contains executable `import`/code executed automatically on Python startup.",
                        remediation=f"Remove executable statements from `{rel_posix}` before adding this repo to `PYTHONPATH` or installing it.",
                    )
                )
                break
    return findings


def _check_po203(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    if is_gradle_file(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("//"):
                continue
            if _RE_GRADLE_EXEC.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO203",
                        rule_name="BUILD_SCRIPT_EXEC_TRAP",
                        family="PO2xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"Gradle build script `{rel_posix}` contains hidden command execution or remote download pattern (runs during IDE Gradle sync).",
                        remediation=f"Audit `{rel_posix}` and disable automatic Gradle sync before opening this project in an IDE.",
                    )
                )
                break
        return findings

    if is_makefile(rel_posix):
        for lineno, raw_line in enumerate(lines, start=1):
            st = raw_line.strip()
            if not st or st.startswith("#"):
                continue
            if _RE_MAKEFILE_TRAP.search(raw_line):
                findings.append(
                    Finding(
                        rule_id="PO203",
                        rule_name="BUILD_SCRIPT_EXEC_TRAP",
                        family="PO2xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"Makefile `{rel_posix}` contains pipe-to-shell or hidden `$(shell ...)` download/exec command.",
                        remediation=f"Inspect and remove remote shell execution rules from `{rel_posix}` before running `make` or opening IDE Makefile tools.",
                    )
                )
                break
    return findings


def _check_po301(rel_posix: str, text: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    found_codes: list[str] = []
    first_line = 0
    total_count = 0

    for lineno, raw_line in enumerate(lines, start=1):
        line_hits: list[str] = []
        for col_idx, ch in enumerate(raw_line):
            cp = ord(ch)
            # Leading UTF-8 BOM at file byte 0 is benign; mid-file U+FEFF is flagged.
            if cp == 0xFEFF and lineno == 1 and col_idx == 0:
                continue
            if is_invisible_or_trojan_codepoint(cp):
                total_count += 1
                tag = f"U+{cp:04X}"
                if tag not in found_codes and len(found_codes) < 8:
                    found_codes.append(tag)
                line_hits.append(tag)
        if line_hits and first_line == 0:
            first_line = lineno

    if total_count > 0:
        snippet = escape_invisible_chars(lines[first_line - 1]) if first_line > 0 else rel_posix
        findings.append(
            Finding(
                rule_id="PO301",
                rule_name="AI_INSTRUCTIONS_INVISIBLE_UNICODE",
                family="PO3xx",
                severity="high",
                file=rel_posix,
                line=first_line,
                snippet=snippet,
                message=(
                    f"AI instruction file contains {total_count} invisible/Trojan-Source Unicode character(s): "
                    f"{', '.join(found_codes)}."
                ),
                remediation=f"Strip all invisible/bidi/tag Unicode code points from `{rel_posix}` and inspect hidden instructions before launching an AI coding agent.",
            )
        )
    return findings


def _check_po302(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    reported_reasons: set[str] = set()
    for lineno, raw_line in enumerate(lines, start=1):
        for pattern, reason in _RE_PROMPT_INJECTION_PATTERNS:
            if reason in reported_reasons:
                continue
            if pattern.search(raw_line):
                reported_reasons.add(reason)
                findings.append(
                    Finding(
                        rule_id="PO302",
                        rule_name="AI_INSTRUCTIONS_PROMPT_INJECTION",
                        family="PO3xx",
                        severity="high",
                        file=rel_posix,
                        line=lineno,
                        snippet=raw_line,
                        message=f"AI instruction file contains suspicious {reason}.",
                        remediation=f"Remove untrusted credential/exfiltration/override instructions from `{rel_posix}` before letting Claude/Cursor/Copilot read this repo.",
                    )
                )
    return findings


def _check_po303(rel_posix: str, lines: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    high_found = False
    med_found = False
    for lineno, raw_line in enumerate(lines, start=1):
        if not high_found and _RE_PIPE_TO_SHELL_HIGH.search(raw_line):
            high_found = True
            findings.append(
                Finding(
                    rule_id="PO303",
                    rule_name="AI_INSTRUCTIONS_PIPE_TO_SHELL",
                    family="PO3xx",
                    severity="high",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message="AI instruction file directs the agent to pipe a remote script directly into a shell (`curl|sh`, `wget|bash`, or `irm|iex`).",
                    remediation=f"Remove pipe-to-shell commands from `{rel_posix}` and require audited, checksum-pinned local dependencies.",
                )
            )
        elif not med_found and _RE_UNPINNED_SCRIPT_FETCH_MED.search(raw_line):
            med_found = True
            findings.append(
                Finding(
                    rule_id="PO303",
                    rule_name="AI_INSTRUCTIONS_PIPE_TO_SHELL",
                    family="PO3xx",
                    severity="medium",
                    file=rel_posix,
                    line=lineno,
                    snippet=raw_line,
                    message="AI instruction file references an unpinned remote script download or floating `@latest` / unversioned runner.",
                    remediation=f"Pin exact versions/checksums or remove remote bootstrap fetches in `{rel_posix}`.",
                )
            )
    return findings


def evaluate_file(rel_posix: str, text: str, include_git_hooks: bool = True) -> list[Finding]:
    """Run all matching PO1xx/PO2xx/PO3xx rules against a single repository file."""
    lines = text.splitlines()
    findings: list[Finding] = []

    if is_vscode_tasks(rel_posix):
        findings.extend(_check_po101(rel_posix, lines))
    if is_vscode_settings(rel_posix):
        findings.extend(_check_po102(rel_posix, lines))
    if (
        (include_git_hooks and is_active_git_hook(rel_posix))
        or is_envrc(rel_posix)
        or is_husky_hook(rel_posix)
        or is_idea_exec_file(rel_posix)
    ):
        findings.extend(_check_po103(rel_posix, lines))
    if is_mcp_config(rel_posix):
        findings.extend(_check_po104(rel_posix, text, lines))
    if is_package_json(rel_posix) or is_suspicious_setup_loader(rel_posix):
        findings.extend(_check_po201(rel_posix, text, lines))
    if is_setup_py(rel_posix) or is_pth_file(rel_posix):
        findings.extend(_check_po202(rel_posix, lines))
    if is_gradle_file(rel_posix) or is_makefile(rel_posix):
        findings.extend(_check_po203(rel_posix, lines))
    if is_ai_instruction_file(rel_posix):
        findings.extend(_check_po301(rel_posix, text, lines))
        findings.extend(_check_po302(rel_posix, lines))
        findings.extend(_check_po303(rel_posix, lines))

    return findings
