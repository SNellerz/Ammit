---
id: AMMIT-RT-001
title: "Container runtime selection"
---

# AMMIT-RT-001 — Container runtime selection

- **Name:** `runtime_isolation_profile`
- **Area:** `RT`
- **Default severity:** `INFO`

## What it checks

Reports non-default runtimes and stronger sandbox runtimes available to the daemon.

## Why it matters

Alternative runtimes can materially strengthen or weaken isolation and should be visible to scanners.

## Remediation

Review the selected runtime and prefer a sandboxing runtime where the workload permits.

## References

- [https://docs.docker.com/engine/daemon/alternative-container-runtimes/](https://docs.docker.com/engine/daemon/alternative-container-runtimes/)
