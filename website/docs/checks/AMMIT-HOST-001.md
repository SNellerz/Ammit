---
id: AMMIT-HOST-001
title: "Daemon is not rootless"
---

# AMMIT-HOST-001 — Daemon is not rootless

- **Name:** `daemon_not_rootless`
- **Area:** `HOST`
- **Default severity:** `HIGH`

## What it checks

Checks whether the Docker daemon runs in rootless mode.

## Why it matters

Rootless mode limits daemon and container impact if an engine isolation flaw is exploited.

## Remediation

Run Docker Engine in rootless mode where operationally supported.

## References

- [CIS Docker Benchmark 1.2.14](CIS Docker Benchmark 1.2.14)
- [https://docs.docker.com/engine/security/rootless/](https://docs.docker.com/engine/security/rootless/)
