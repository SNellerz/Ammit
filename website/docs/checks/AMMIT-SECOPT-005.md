---
id: AMMIT-SECOPT-005
title: "Masked system paths unconfined"
---

# AMMIT-SECOPT-005 — Masked system paths unconfined

- **Name:** `system_paths_unconfined`
- **Area:** `SECOPT`
- **Default severity:** `HIGH`

## What it checks

Checks for unmasked default /proc and /sys paths.

## Why it matters

Unmasking runtime system paths exposes kernel information and control files that Docker normally protects.

## Remediation

Remove systempaths=unconfined and retain Docker's masked paths.

**Docker:** `remove --security-opt systempaths=unconfined`

## References

- [https://docs.docker.com/engine/containers/run/#security-configuration](https://docs.docker.com/engine/containers/run/#security-configuration)
