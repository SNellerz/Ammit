---
id: AMMIT-SECOPT-002
title: "Seccomp disabled"
---

# AMMIT-SECOPT-002 — Seccomp disabled

- **Name:** `seccomp_disabled`
- **Area:** `SECOPT`
- **Default severity:** `HIGH`

## What it checks

Checks for an explicitly unconfined seccomp profile.

## Why it matters

Disabling seccomp exposes the workload to the full kernel syscall surface.

## Remediation

Remove seccomp=unconfined or provide a narrowly scoped seccomp profile.

**Docker:** `remove --security-opt seccomp=unconfined`

## References

- [https://docs.docker.com/engine/security/seccomp/](https://docs.docker.com/engine/security/seccomp/)
