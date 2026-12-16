---
name: Bug report
about: Report a reproducible defect or false positive/negative in preopen
title: "[bug] "
labels: bug
---

## Summary
A concise description of the unexpected behavior.

## Minimal Synthetic Reproduction
Provide a minimal synthetic fixture (no real credentials, live exploit payloads, or private host paths) and exact `preopen` command:

```bash
PYTHONPATH=src python -B -m preopen scan ...
```

## Expected vs Actual Behavior
- **Expected** (including exit code `0` / `1` / `2` and rule IDs `PO101`–`PO303`):
- **Actual**:

## Environment
- OS:
- Python version:
- `preopen --version`:
