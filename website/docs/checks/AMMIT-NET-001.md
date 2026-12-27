---
id: AMMIT-NET-001
title: "Host network namespace"
---

# AMMIT-NET-001 — Host network namespace

- **Name:** `host_network_namespace`
- **Area:** `NET`
- **Default severity:** `MEDIUM`

## What it checks

Checks whether the container shares the host network namespace.

## Why it matters

Host networking removes network isolation and lets a container bind host interfaces directly.

## Remediation

Use a private Docker network instead of host networking.

**Docker:** `remove --network host`

## References

- [CIS Docker Benchmark 5.9](CIS Docker Benchmark 5.9)
