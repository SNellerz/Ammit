---
id: AMMIT-FS-002
title: "Runtime system paths unprotected"
---

# AMMIT-FS-002 — Runtime system paths unprotected

- **Name:** `runtime_paths_unprotected`
- **Area:** `FS`
- **Default severity:** `HIGH`

## What it checks

Checks that non-privileged containers retain Docker's masked and read-only system paths.

## Why it matters

Empty masked or read-only path lists expose sensitive /proc and /sys kernel controls.

## Remediation

Restore the runtime's default masked and read-only paths or use a compatible OCI runtime.

**Docker:** `remove --security-opt systempaths=unconfined`

## References

- [https://docs.docker.com/engine/containers/run/#security-configuration](https://docs.docker.com/engine/containers/run/#security-configuration)
