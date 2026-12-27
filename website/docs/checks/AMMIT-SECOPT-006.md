---
id: AMMIT-SECOPT-006
title: "Container sysctls configured"
---

# AMMIT-SECOPT-006 — Container sysctls configured

- **Name:** `sysctls_configured`
- **Area:** `SECOPT`
- **Default severity:** `MEDIUM`

## What it checks

Checks for explicit kernel parameter overrides on the container.

## Why it matters

Sysctl overrides can relax namespaced kernel controls and require security review.

## Remediation

Remove unnecessary sysctl overrides and retain the namespaced defaults.

**Docker:** `remove --sysctl <key=value>`

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#sysctl](https://docs.docker.com/reference/cli/docker/container/run/#sysctl)
