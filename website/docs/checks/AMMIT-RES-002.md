---
id: AMMIT-RES-002
title: "OOM killing disabled"
---

# AMMIT-RES-002 — OOM killing disabled

- **Name:** `oom_kill_disabled`
- **Area:** `RES`
- **Default severity:** `MEDIUM`

## What it checks

Checks whether the runtime is prevented from killing an out-of-memory container.

## Why it matters

Disabling OOM killing can leave the host or neighbouring workloads resource-starved.

## Remediation

Allow the kernel to terminate an out-of-memory process.

**Docker:** `remove --oom-kill-disable`

## References

- [https://docs.docker.com/engine/containers/runmetrics/#oom-kill-disable](https://docs.docker.com/engine/containers/runmetrics/#oom-kill-disable)
