---
id: AMMIT-ENV-003
title: "Kubernetes Secret injected as environment"
---

# AMMIT-ENV-003 — Kubernetes Secret injected as environment

- **Name:** `secret_injected_as_environment`
- **Area:** `ENV`
- **Default severity:** `MEDIUM`
- **Sources:** `kubernetes`

## What it checks

Checks for Secret objects exposed through envFrom or valueFrom.

## Why it matters

Environment variables are inherited by child processes and often reach logs and crash reports; mounted files do not.

## Remediation

Mount the Secret as a read-only volume and read it from a file.

## References

- [https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html)
