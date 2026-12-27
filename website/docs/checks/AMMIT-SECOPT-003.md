---
id: AMMIT-SECOPT-003
title: "AppArmor disabled"
---

# AMMIT-SECOPT-003 — AppArmor disabled

- **Name:** `apparmor_disabled`
- **Area:** `SECOPT`
- **Default severity:** `HIGH`

## What it checks

Checks for an explicitly unconfined AppArmor profile.

## Why it matters

Disabling AppArmor removes mandatory access controls around files, capabilities, and network access.

## Remediation

Remove apparmor=unconfined and use Docker's default or a workload-specific profile.

**Docker:** `remove --security-opt apparmor=unconfined`

## References

- [https://docs.docker.com/engine/security/apparmor/](https://docs.docker.com/engine/security/apparmor/)
