# Changelog

All notable changes to `preopen` are documented in this file.

## [v0.1.0] - 2026-12-31

### Added
- Added GitHub Actions PyPI and TestPyPI OIDC Trusted Publishing workflow (`.github/workflows/publish-pypi.yml`) with distribution checks and fresh-venv wheel CLI smoke testing.

### Changed
- Promoted `preopen` from preview (`v0.1.0-preview.1` / `0.1.0rc1`) to stable release `v0.1.0` (`0.1.0`), unifying package, CLI, scan report, and quarantine command version metadata.

## [v0.1.0-preview.1] - 2026-12-16

### Added
- Pure Python 3.11+ standard-library CLI (`preopen` / `python -m preopen`) with zero third-party runtime dependencies and strict three-state exit contract (`0` safe, `1` traps detected, `2` unable).
- `preopen scan <repo-dir>`: deterministic static scanner across 3 rule families (`PO101`–`PO303`):
  - `PO101`–`PO104`: `.vscode/tasks.json` `folderOpen` RCE, `.vscode/settings.json` workspace hijack, `.idea`/`.envrc`/`.git/hooks/*`/`.husky/*` auto-exec, and `.mcp.json` unpinned/pipe/plaintext-secret traps (cross-referencing `mcplock`).
  - `PO201`–`PO203`: `package.json` lifecycle hooks & `.github/setup.js` (*AI Hulud*) supply-chain loaders, Python `setup.py` / `.pth` startup exec, and Gradle / `Makefile` hidden execution traps.
  - `PO301`–`PO303`: AI instruction file (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `.cursor/rules/*`, `.windsurfrules`, `.github/copilot-instructions.md`, `.clinerules`) invisible/Trojan-Source Unicode smuggling, prompt-injection credential exfiltration, and pipe-to-shell remote installs.
- Automatic deterministic redaction of host user paths (`<USER_HOME>`) and secret token prefixes across stdout and create-only `--out` reports (`report.json`, `report.md`, zero-script CSP-hardened `report.html`).
- `preopen quarantine-cmd` and `preopen clone <repo-url> <dest> --run-scan` applying hardened Git flags (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.symlinks=false`) with git option-injection guards.
- Strictly synthetic `examples/clean-repo/` and `examples/trapped-repo/` fixtures, `examples/run_demo.py`, 15-second terminal GIF, overview SVG, offline transcript, equal-line bilingual READMEs, comprehensive `unittest` suite, and cross-platform CI.
