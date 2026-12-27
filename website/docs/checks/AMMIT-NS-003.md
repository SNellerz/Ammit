---
id: AMMIT-NS-003
title: "Host UTS namespace"
---

# AMMIT-NS-003 — Host UTS namespace

- **Name:** `host_uts_namespace`
- **Area:** `NS`
- **Default severity:** `LOW`

## What it checks

Checks for sharing a host namespace.

## Why it matters

Host namespace sharing weakens container isolation and exposes processes or resources belonging to the host.

## Remediation

Use a private UTS namespace.

**Docker:** `remove --uts=host`

## References

- [CIS Docker Benchmark 5.21](CIS Docker Benchmark 5.21)
