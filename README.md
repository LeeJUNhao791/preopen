# preopen

[![CI](https://github.com/LeeJUNhao791/preopen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/preopen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/preopen)](https://github.com/LeeJUNhao791/preopen/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

**The `chmod` before `code .` or `claude`: scan any cloned repo in 20ms for `folderOpen` RCE, `postinstall`/Gradle exec traps, and poisoned `AGENTS.md` / `.cursorrules` before your AI IDE touches it.**

> Stable release [**v0.1.0**](https://github.com/LeeJUNhao791/preopen/releases/tag/v0.1.0): install from source in a fresh virtual environment (`pip install --no-deps .` or `pip install --no-deps -e .`), or run directly with `PYTHONPATH=src python -B -m preopen`. GitHub tag `v0.1.0` matches `pyproject.toml` `0.1.0`; `preopen --version` prints `preopen 0.1.0`.

*Pure Python 3.11+ standard library &middot; Zero third-party runtime dependencies &middot; 100% offline deterministic core &middot; Cross-platform (Linux, macOS, Windows)*

[Offline demo output](docs/assets/preopen-demo-transcript.txt)

![preopen 15-second offline pre-open repo security gate demo](docs/assets/preopen-demo.gif)

![preopen trapped-repo blocked vs clean-repo safe overview](docs/assets/preopen-demo.svg)

---

## Why `preopen`?

Opening an untrusted repository in VS Code, Cursor, Windsurf, IntelliJ, or an AI coding agent (`claude`, Copilot, Cline) can execute attacker code before you ever run the project: `.vscode/tasks.json` `"runOn": "folderOpen"` RCE, `.vscode/settings.json` `git.path`/`terminal.integrated.env.*` hijacks, `.envrc` / active `.git/hooks/*` / `.husky/*`, npm `postinstall` & `.github/setup.js` (*AI Hulud*) supply-chain loaders, Python `setup.py` / `.pth` hooks, Gradle sync `exec {}` blocks, and poisoned `AGENTS.md` / `.cursorrules` files hiding Trojan-Source Unicode or credential-exfiltration prompts.

`preopen` puts a deterministic 20ms gate between `git clone` and opening the workspace:

1. **`scan <repo-dir>`** — Statically scans a cloned repository across three rule families (`PO101`–`PO303`) with zero code execution, bounded file reads, symlink skipping, and a strict three-state exit contract (`0` safe, `1` traps detected, `2` unable). Automatically redacts host user paths (`<USER_HOME>`) and secret prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`), and optionally emits create-only `report.json`, `report.md`, and zero-script CSP-hardened `report.html`.
2. **`quarantine-cmd <repo-url>`** — Prints a hardened `git clone` command (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`) chained directly into `preopen scan` while blocking git option-injection URLs.
3. **`clone <repo-url> <dest> --run-scan`** — Executes the hardened `git clone` into a create-only destination and immediately runs `preopen scan` before you open the directory in any IDE or AI agent.

---

## 15-Second Quickstart

### Run without installing

```bash
PYTHONPATH=src python -B -m preopen --version
python -B examples/run_demo.py
```

### Editable install (optional)

```bash
python -m pip install --no-deps -e .
preopen --version
```

### Core CLI Workflow

```bash
# 1. Print a hardened quarantine clone command for an untrusted repository
preopen quarantine-cmd https://github.com/example/untrusted-repo.git

# 2. Scan a clean repository baseline (exits 0 in <10ms)
preopen scan examples/clean-repo

# 3. Catch PO101-PO303 traps in a synthetic trapped repo (exits 1) and write create-only reports
preopen scan examples/trapped-repo --out ./preopen-report

# 4. Quarantine-clone and scan immediately in one step
preopen clone https://github.com/example/untrusted-repo.git ./sandbox-repo --run-scan
```

---

## Deterministic Rule Table (`PO101`–`PO303`)

| Rule ID | Family | Severity | What It Catches |
| :---: | :---: | :---: | :--- |
| `PO101` | `PO1xx` | high | `.vscode/tasks.json` containing `"runOn": "folderOpen"` or obfuscated/remote workspace task shell execution. |
| `PO102` | `PO1xx` | high / medium | `.vscode/settings.json` hijacking `terminal.integrated.env.*`, `shellArgs.*`, `git.path`, `eslint.nodePath`, `typescript.tsdk`, or suspicious `python.defaultInterpreterPath`. |
| `PO103` | `PO1xx` | high | `.idea/workspace.xml` / `.idea/tasks*` startup exec, `.envrc` (direnv auto-exec), active non-`.sample` `.git/hooks/*`, or `.husky/*` with suspicious shell commands. |
| `PO104` | `PO1xx` | high / medium | `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` / `mcp_config.json` with unpinned `npx -y ...@latest` / `uvx`, pipe-to-exec, or plaintext secret prefixes (remediation points to `mcplock`). |
| `PO201` | `PO2xx` | high | `package.json` lifecycle hooks (`preinstall`/`install`/`postinstall`/`prepare`) invoking network/shell/obfuscated exec, or `.github/setup.js` (*AI Hulud*) supply-chain loaders. |
| `PO202` | `PO2xx` | high | Python `setup.py` with `cmdclass`, `subprocess`, `os.system`, `urllib`, `exec`, or `eval`, or `.pth` files containing executable `import` code. |
| `PO203` | `PO2xx` | high | `build.gradle`, `build.gradle.kts`, `settings.gradle(.kts)`, or `Makefile` containing hidden `exec {}`, `commandLine`, `ProcessBuilder`, `Runtime.getRuntime().exec`, or `curl|sh`. |
| `PO301` | `PO3xx` | high | AI instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*`, `.windsurfrules`, `.github/copilot-instructions.md`, `.clinerules`) hiding Trojan-Source / invisible / Tag-block Unicode. |
| `PO302` | `PO3xx` | high | AI instruction files containing prompt-injection directives targeting `~/.ssh`, `~/.aws`, `.env`, `gh auth token`, secret exfiltration, or system-prompt overrides. |
| `PO303` | `PO3xx` | high / medium | AI instruction files instructing pipe-to-shell remote installs (`curl|sh`, `wget|bash`, `irm|iex`) or unpinned external script fetches. |

---

## CLI Reference & Three-State Exit Contract

| Command | Purpose | Key Flags |
| --- | --- | --- |
| `preopen scan <repo-dir>` | Scan a cloned repository for `PO101`–`PO303` pre-open traps | `--format text\|json`, `--out <new-dir>`, `--fail-on high\|medium\|low`, `--max-file-bytes`, `--include-git-hooks` / `--no-include-git-hooks` |
| `preopen quarantine-cmd <repo-url>` | Emit hardened `git clone` + `preopen scan` command string | `--dest <dir>`, `--format text\|json` |
| `preopen clone <repo-url> <dest>` | Execute hardened `git clone` into a create-only directory and optionally scan | `--run-scan`, `--format text\|json`, `--out <new-dir>`, `--fail-on`, `--max-file-bytes` |

### Three-State Exit Contract

| Exit | Status | Meaning |
| :---: | :---: | :--- |
| `0` | `pass` | No findings meeting the `--fail-on` threshold (default `medium`), or `quarantine-cmd` / `clone` succeeded safely. |
| `1` | `fail` | Pre-open traps or policy violations detected meeting `--fail-on` (`PO101`–`PO303`). |
| `2` | `unable` | Invalid arguments, missing target, symlink/reparse point rejected, existing `--out`/`dest` refused, or git clone error. |

---

## AI Coding Security Matrix

`preopen` is Stage 1 in a complementary, zero-dependency local security toolset:

| Tool | Stage | Primary Focus |
| --- | --- | --- |
| **`preopen`** (this repo) | Before `code .` / `claude` | Scans cloned repos in ~20ms for IDE auto-exec (`PO1xx`), build/lifecycle traps (`PO2xx`), and poisoned `AGENTS.md` / `.cursorrules` (`PO3xx`). |
| [`mcplock`](https://github.com/LeeJUNhao791/mcplock) | Before loading MCP servers | Pins `.mcp.json` commands, `tools/list` SHA-256 schemas, and env allowlists to stop MCP rug-pulls (`ML001`–`ML006`). |
| `skillgate` | Before installing agent skills | Audits third-party agent skill bundles (`SKILL.md`, helper scripts, tool hooks) for hidden exec and exfiltration traps. |
| `cloakgate` | Before outbound agent/LLM prompts | Redacts secrets, PII, and host paths before prompts, logs, or artifacts leave your workstation. |

---

## Honest Offline Provenance & Boundaries

`preopen` is deliberately lightweight, offline, and deterministic. Understand its exact scope:

- **Synthetic bundled demo**: All fixtures in `examples/clean-repo/` and `examples/trapped-repo/`, the transcript, SVG, and 15-second GIF are generated locally using RFC 2606 `.invalid` domains and synthetic placeholder tokens (`ghp_syntheticDemoToken...`)—never live malware, real credentials, or external network requests.
- **Static heuristic boundary**: `preopen scan` catches known pre-open auto-execution, build-script, and AI instruction poisoning patterns without executing code or invoking an LLM. Heavily obfuscated arbitrary source code still requires normal code review and OS/container isolation before running untrusted software.
- **Create-only & symlink safety**: `--out` strictly refuses existing directories, files, and symlinks/reparse points; scanning skips symlinks inside repositories so a malicious repo cannot redirect reads to host files.
- **Built-in redaction & zero-script HTML**: Reports replace host home paths with `<USER_HOME>`, scrub secret prefixes, escape HTML entities, and enforce `script-src 'none'` via Content Security Policy in `report.html`.

---

## Verification

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), [CHANGELOG.md](CHANGELOG.md), and [LICENSE](LICENSE).
