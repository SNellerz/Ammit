---
id: AMMIT-RES-004
title: "No CPU limit"
---

# AMMIT-RES-004 — No CPU limit

- **Name:** `no_cpu_limit`
- **Area:** `RES`
- **Default severity:** `LOW`
- **Sources:** `compose`, `containerd`, `docker`, `oci`, `podman`

## What it checks

Checks whether the container has a CPU limit.

## Why it matters

Without a limit, one busy or compromised container can starve its neighbours of CPU time.

## Remediation

Set a CPU limit based on measured workload needs.

**Docker:** `add --cpus <n>`

## References

- [https://docs.docker.com/engine/containers/resource_constraints/#cpu](https://docs.docker.com/engine/containers/resource_constraints/#cpu)
