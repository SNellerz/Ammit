---
id: AMMIT-NS-001
title: "Host PID namespace"
---

# AMMIT-NS-001 — Host PID namespace

- **Name:** `host_pid_namespace`
- **Area:** `NS`
- **Default severity:** `HIGH`

## What it checks

Checks for sharing a host namespace.

## Why it matters

Host namespace sharing weakens container isolation and exposes processes or resources belonging to the host.

## Remediation

Use a private PID namespace.

**Docker:** `remove --pid=host`

## References

- [CIS Docker Benchmark 5.15](CIS Docker Benchmark 5.15)
