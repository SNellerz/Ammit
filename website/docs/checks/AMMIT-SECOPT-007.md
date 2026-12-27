---
id: AMMIT-SECOPT-007
title: "AppArmor profile missing"
---

# AMMIT-SECOPT-007 — AppArmor profile missing

- **Name:** `apparmor_profile_missing`
- **Area:** `SECOPT`
- **Default severity:** `MEDIUM`

## What it checks

Checks for a missing AppArmor profile when the daemon supports AppArmor.

## Why it matters

Without an AppArmor profile, the container lacks AppArmor mandatory access controls on an AppArmor-enabled host.

## Remediation

Use Docker's default AppArmor profile or a workload-specific profile.

**Docker:** `remove settings that disable AppArmor`

## References

- [https://docs.docker.com/engine/security/apparmor/](https://docs.docker.com/engine/security/apparmor/)
