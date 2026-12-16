# Security Policy

## Scope

`preopen` is an offline, deterministic pre-open repository security scanner and quarantine-clone helper. It scans untrusted repositories statically before you run `code .`, `cursor .`, `claude`, `npm install`, `pip install`, or `gradle` sync. It never executes repository scripts, makes zero network calls during `scan`, and redacts host user paths and common secret prefixes from all outputs.

### Security Guarantees & Known Boundaries

- **Read-only static scanning**: `preopen scan` only performs bounded UTF-8 text reads (`--max-file-bytes`, default 1 MiB) and skips symlinks/reparse points inside repositories so a malicious repo cannot lure the scanner into reading host files outside the working tree.
- **Create-only & symlink guards**: `--out <new-dir>` strictly refuses existing directories, files, POSIX symlinks, and Windows reparse points/junctions. `preopen clone` enforces `core.hooksPath=/dev/null`, `core.fsmonitor=false`, and `core.symlinks=false`, rejects destination overwrite/symlinks, and blocks leading `-` git option injection on repository URLs.
- **Redaction & zero-script CSP HTML**: Reports redact OS user home paths (`C:\Users\*`, `/Users/*`, `/home/*`) to `<USER_HOME>`, scrub known secret prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`, etc.), escape HTML entities, and enforce `script-src 'none'` via Content Security Policy in `report.html`.
- **Static heuristic boundary**: `preopen` catches well-known pre-open RCE, build-hook, and AI instruction poisoning patterns (`PO101`–`PO303`). It does not replace OS containers/VMs, runtime sandboxing, or full code review before running arbitrary application code.

## Reporting a Vulnerability

Please report security defects, rule bypasses, redaction leaks, or symlink/path handling issues via GitHub Security Advisories with a minimal synthetic reproduction containing no real credentials or private host paths.
