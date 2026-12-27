---
id: AMMIT-CAP-001
title: "Adds all capabilities"
---

# AMMIT-CAP-001 — Adds all capabilities

- **Name:** `all_capabilities_added`
- **Area:** `CAP`
- **Default severity:** `CRITICAL`

## What it checks

Checks for CAP_SYS_ADMIN, CAP_ALL, or the equivalent addition of every Linux capability.

## Why it matters

Adding all capabilities is effectively privileged mode and removes a primary container isolation boundary.

## Remediation

Remove --cap-add ALL and add only capabilities explicitly required.

**Docker:** `remove --cap-add ALL`

## References

- [https://docs.docker.com/engine/security/#linux-kernel-capabilities](https://docs.docker.com/engine/security/#linux-kernel-capabilities)
