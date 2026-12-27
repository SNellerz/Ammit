---
id: AMMIT-CAP-003
title: "Capability hardening"
---

# AMMIT-CAP-003 — Capability hardening

- **Name:** `drop_all_capabilities`
- **Area:** `CAP`
- **Default severity:** `LOW`

## What it checks

Checks whether the container drops all capabilities before adding required exceptions.

## Why it matters

Starting from no capabilities applies least privilege to the container's Linux process.

## Remediation

Drop all capabilities and add back only individually required capabilities.

**Docker:** `add --cap-drop ALL`

## References

- [https://docs.docker.com/engine/security/#linux-kernel-capabilities](https://docs.docker.com/engine/security/#linux-kernel-capabilities)
