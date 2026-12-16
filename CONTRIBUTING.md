# Contributing to preopen

Thank you for helping make cloning and opening untrusted repositories safer for developers and AI coding agents.

## Ground Rules

1. **Zero third-party runtime dependencies**: keep `src/preopen/` strictly on the Python 3.11+ standard library.
2. **100% offline & deterministic core**: `scan` and `quarantine-cmd` must never make network calls, execute untrusted repository code, or invoke LLMs.
3. **Create-only & symlink/reparse-point safety**: `--out` must refuse existing directories/files and symlinks/reparse points; `scan` must never follow symlinks outside the repository.
4. **Host-path & secret redaction, synthetic fixtures only**: never commit real host paths, private tokens, or live malware samples in `examples/` or `tests/`.

## Running Verification Locally

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```
