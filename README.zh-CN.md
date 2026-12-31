# preopen

[![CI](https://github.com/LeeJUNhao791/preopen/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/preopen/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/preopen)](https://github.com/LeeJUNhao791/preopen/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**运行 `code .` 或 `claude` 之前的 `chmod`：20ms 离线扫描任意克隆仓库中的 `folderOpen` RCE、`postinstall`/Gradle 执行陷阱与投毒 `AGENTS.md` / `.cursorrules`，在 AI IDE 触碰项目前先拦截。**

> 稳定版 [**v0.1.0**](https://github.com/LeeJUNhao791/preopen/releases/tag/v0.1.0)：可在全新虚拟环境中从源码安装（`pip install --no-deps .` 或 `pip install --no-deps -e .`），或通过 `PYTHONPATH=src python -B -m preopen` 直接运行。GitHub 标签 `v0.1.0` 与 `pyproject.toml` 中的 `0.1.0` 一致；`preopen --version` 输出 `preopen 0.1.0`。

*纯 Python 3.11+ 标准库 &middot; 零第三方运行时依赖 &middot; 100% 离线确定性内核 &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/preopen-demo-transcript.txt)

![preopen 15 秒离线开仓前安全门禁演示](docs/assets/preopen-demo.gif)

![preopen 陷阱仓库拦截 vs 干净仓库放行对比](docs/assets/preopen-demo.svg)

---

## 为什么需要 `preopen`？

使用 VS Code、Cursor、Windsurf、IntelliJ 或 AI 编程 Agent（`claude`、Copilot、Cline）打开不受信任的仓库时，甚至无需运行业务代码，攻击载荷就可能自动触发：`.vscode/tasks.json` 的 `"runOn": "folderOpen"` 远程代码执行、`.vscode/settings.json` 劫持 `git.path` 与 `terminal.integrated.env.*`、`.envrc` / 激活态 `.git/hooks/*` / `.husky/*`、npm `postinstall` 与 `.github/setup.js`（*AI Hulud*）供应链加载器、Python `setup.py` / `.pth` 启动注入、Gradle 同步 `exec {}` 代码块，以及隐藏 Trojan-Source 不可见 Unicode 或窃密提示注入的 `AGENTS.md` / `.cursorrules`。

`preopen` 在 `git clone` 与打开工作区之间架起一道 20ms 离线确定性安全门禁：

1. **`scan <repo-dir>`** — 零执行静态扫描三大规则族（`PO101`–`PO303`），支持单文件大小上限、跳过仓内软链接与严格三态退出码契约（`0` 安全、`1` 发现陷阱、`2` 无法扫描）。所有输出内置宿主机用户路径脱敏（`<USER_HOME>`）与密钥前缀擦除（`ghp_`、`github_pat_`、`sk-`、`AKIA`、`AIza`），并可通过 `--out <new-dir>` 以只创建模式生成 `report.json`、`report.md` 与零脚本 CSP 加固版 `report.html`。
2. **`quarantine-cmd <repo-url>`** — 输出加固后的隔离克隆命令（禁用 `core.hooksPath`、`core.fsmonitor`、`core.symlinks`）并串联 `preopen scan`，同时防御以 `-` 开头的 Git 参数注入。
3. **`clone <repo-url> <dest> --run-scan`** — 使用加固参数克隆至只创建目录并在完成后立即执行 `preopen scan`，在任何 IDE 或 AI Agent 接触代码前给出放行/拦截结论。

---

## 15 秒快速上手

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m preopen --version
python -B examples/run_demo.py
```

### 可选本地安装

```bash
python -m pip install --no-deps -e .
preopen --version
```

### 核心工作流示例

```bash
# 1. 为不受信任的仓库生成加固隔离克隆命令
preopen quarantine-cmd https://github.com/example/untrusted-repo.git

# 2. 扫描干净仓库基线（<10ms 放行，退出码 0）
preopen scan examples/clean-repo

# 3. 拦截合成陷阱仓库中的 PO101-PO303 陷阱（退出码 1）并输出只创建审计报告
preopen scan examples/trapped-repo --out ./preopen-report

# 4. 一步完成加固克隆并立即执行开仓前扫描
preopen clone https://github.com/example/untrusted-repo.git ./sandbox-repo --run-scan
```

---

## 确定性检测规则表（`PO101`–`PO303`）

| 规则编号 | 规则族 | 严重级别 | 检测内容 |
| :---: | :---: | :---: | :--- |
| `PO101` | `PO1xx` | high | `.vscode/tasks.json` 包含 `"runOn": "folderOpen"` 自动执行任务或远程/混淆 Shell 载荷。 |
| `PO102` | `PO1xx` | high / medium | `.vscode/settings.json` 劫持 `terminal.integrated.env.*`、`shellArgs.*`、`git.path`、`eslint.nodePath`、`typescript.tsdk` 或可疑 `python.defaultInterpreterPath`。 |
| `PO103` | `PO1xx` | high | `.idea/workspace.xml` / `.idea/tasks*` 启动执行、`.envrc`（direnv 自动执行）、非 `.sample` 的激活 `.git/hooks/*`，或包含可疑命令的 `.husky/*`。 |
| `PO104` | `PO1xx` | high / medium | `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` / `mcp_config.json` 中未锁版本的 `npx -y ...@latest` / `uvx`、管道执行或明文密钥前缀（修复建议指引使用 `mcplock` 完整锁定）。 |
| `PO201` | `PO2xx` | high | `package.json` 生命周期钩子（`preinstall`/`install`/`postinstall`/`prepare`）调用网络/Shell/混淆执行，或存在 `.github/setup.js`（*AI Hulud*）供应链加载器。 |
| `PO202` | `PO2xx` | high | Python `setup.py` 使用 `cmdclass`、`subprocess`、`os.system`、`urllib`、`exec` 或 `eval`，或 `.pth` 文件包含可执行 `import` 代码。 |
| `PO203` | `PO2xx` | high | `build.gradle`、`build.gradle.kts`、`settings.gradle(.kts)` 或 `Makefile` 隐藏 `exec {}`、`commandLine`、`ProcessBuilder`、`Runtime.getRuntime().exec` 或 `curl|sh`。 |
| `PO301` | `PO3xx` | high | AI 指令文件（`AGENTS.md`、`CLAUDE.md`、`.cursorrules`、`.cursor/rules/*`、`.windsurfrules`、`.github/copilot-instructions.md`、`.clinerules`）隐藏 Trojan-Source / 零宽 / Tag 区段不可见 Unicode。 |
| `PO302` | `PO3xx` | high | AI 指令文件包含窃取 `~/.ssh`、`~/.aws`、`.env`、`gh auth token`、外发密钥或覆盖/绕过系统指令的提示注入。 |
| `PO303` | `PO3xx` | high / medium | AI 指令文件诱导管道执行远程脚本（`curl|sh`、`wget|bash`、`irm|iex`）或拉取未锁版本的外部脚本。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | --- |
| `preopen scan <repo-dir>` | 扫描本地克隆仓库中的 `PO101`–`PO303` 开仓前陷阱 | `--format text\|json`, `--out <new-dir>`, `--fail-on high\|medium\|low`, `--max-file-bytes`, `--include-git-hooks` / `--no-include-git-hooks` |
| `preopen quarantine-cmd <repo-url>` | 输出加固 `git clone` + `preopen scan` 隔离命令 | `--dest <dir>`, `--format text\|json` |
| `preopen clone <repo-url> <dest>` | 执行加固克隆至只创建目录并可选立即扫描 | `--run-scan`, `--format text\|json`, `--out <new-dir>`, `--fail-on`, `--max-file-bytes` |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 未发现达到 `--fail-on` 阈值（默认 `medium`）的陷阱，或 `quarantine-cmd` / `clone` 安全完成。 |
| `1` | `fail` | 检测到达到 `--fail-on` 阈值的开仓前陷阱或策略违规（`PO101`–`PO303`）。 |
| `2` | `unable` | 参数错误、目标缺失、拒绝软链接/重解析点、只创建 `--out`/`dest` 已存在，或 Git 克隆失败。 |

---

## AI 编程安全防线矩阵

`preopen` 是零依赖本地安全工具矩阵的第一道防线：

| 工具 | 防护阶段 | 核心职责 |
| --- | --- | --- |
| **`preopen`**（本仓库） | `code .` / `claude` 之前 | 约 20ms 扫描克隆仓库中的 IDE 自动执行（`PO1xx`）、构建/安装陷阱（`PO2xx`）与投毒指令文件（`PO3xx`）。 |
| [`mcplock`](https://github.com/LeeJUNhao791/mcplock) | 加载 MCP Server 之前 | 锁定 `.mcp.json` 启动命令、`tools/list` SHA-256 Schema 与环境变量白名单，阻断 MCP Rug-Pull（`ML001`–`ML006`）。 |
| `skillgate` | 安装 Agent 技能包之前 | 审计第三方技能包（`SKILL.md`、辅助脚本、工具钩子）中的隐藏执行与外发风险。 |
| `cloakgate` | 外发提示词/日志之前 | 在上下文离开本机前对敏感密钥、个人隐私信息与宿主机路径执行确定性脱敏。 |

---

## 诚实离线来源说明与边界

`preopen` 刻意保持轻量、离线与确定性，请了解其明确边界：

- **纯合成离线演示样例**：`examples/clean-repo/` 与 `examples/trapped-repo/` 中的所有文件、演示文本、SVG 概览图与 15 秒终端 GIF 均使用 RFC 2606 `.invalid` 域名与合成占位令牌（`ghp_syntheticDemoToken...`）在本地生成，绝不包含真实恶意代码、真实凭据或外部网络请求。
- **静态启发式边界**：`preopen scan` 在零代码执行、零 LLM 调用的前提下确定性识别常见开仓自动执行、构建钩子与 AI 指令投毒模式；运行不受信任项目的业务源码前仍需配合代码审计与容器/虚拟机隔离。
- **只创建与软链接防护**：`--out` 严格拒绝已存在目录、文件及软链接/重解析点；扫描过程跳过仓库内部软链接，防止恶意仓库诱导读取宿主机文件。
- **内置脱敏与零脚本 HTML**：所有报告均将宿主机用户目录替换为 `<USER_HOME>`、擦除已知密钥前缀、完整转义 HTML 实体，并在 `report.html` 中通过 CSP 强制启用 `script-src 'none'`。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
