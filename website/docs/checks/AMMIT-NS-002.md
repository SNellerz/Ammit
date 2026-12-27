---
id: AMMIT-NS-002
title: "Host IPC namespace"
---

# AMMIT-NS-002 — Host IPC namespace

- **Name:** `host_ipc_namespace`
- **Area:** `NS`
- **Default severity:** `MEDIUM`

## What it checks

Checks for sharing a host namespace.

## Why it matters

Host namespace sharing weakens container isolation and exposes processes or resources belonging to the host.

## Remediation

Use a private IPC namespace.

**Docker:** `remove --ipc=host`

## References

- [CIS Docker Benchmark 5.17](CIS Docker Benchmark 5.17)
