---
id: AMMIT-NS-005
title: "Host user namespace"
---

# AMMIT-NS-005 — Host user namespace

- **Name:** `host_user_namespace`
- **Area:** `NS`
- **Default severity:** `HIGH`

## What it checks

Checks whether the container bypasses daemon user namespace remapping.

## Why it matters

Host user namespace mode maps container UID 0 to host UID 0, defeating user namespace isolation.

## Remediation

Use a private user namespace and do not override it with host mode.

**Docker:** `remove --userns=host`

## References

- [https://docs.docker.com/engine/security/userns-remap/](https://docs.docker.com/engine/security/userns-remap/)
