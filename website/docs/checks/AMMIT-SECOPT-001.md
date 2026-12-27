---
id: AMMIT-SECOPT-001
title: "no-new-privileges"
---

# AMMIT-SECOPT-001 — no-new-privileges

- **Name:** `no_new_privileges`
- **Area:** `SECOPT`
- **Default severity:** `LOW`

## What it checks

Checks whether setuid and file capability escalation are blocked with no-new-privileges.

## Why it matters

Without no-new-privileges, setuid executables can grant a compromised process additional privileges.

## Remediation

Enable no-new-privileges.

**Docker:** `add --security-opt no-new-privileges`

## References

- [https://docs.docker.com/engine/containers/run/#security-configuration](https://docs.docker.com/engine/containers/run/#security-configuration)
