---
name: Feature request
about: Suggest a new rule or enhancement aligned with preopen's offline, zero-dependency design
title: "[feat] "
labels: enhancement
---

## Problem Statement
Describe the pre-open IDE trap, build-system execution vector, or AI instruction poisoning gap.

## Proposed CLI / Rule Design
Include proposed rule ID (`PO1xx` / `PO2xx` / `PO3xx`), severity, false-positive guardrails, exit codes (`0` / `1` / `2`), and remediation wording.

## Scope Check
- [ ] Works 100% offline with Python 3.11+ standard library only (no third-party runtime dependencies).
- [ ] Preserves create-only output safety, symlink/reparse-point rejection, and `<USER_HOME>` + secret redaction.
