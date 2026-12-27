---
id: AMMIT-NS-006
title: "Host cgroup namespace"
---

# AMMIT-NS-006 — Host cgroup namespace

- **Name:** `host_cgroup_namespace`
- **Area:** `NS`
- **Default severity:** `MEDIUM`

## What it checks

Checks whether the container shares the host cgroup namespace.

## Why it matters

A host cgroup namespace reveals host cgroup structure and weakens workload isolation.

## Remediation

Use a private cgroup namespace.

**Docker:** `add --cgroupns=private`

## References

- [https://docs.docker.com/engine/containers/run/#cgroup-namespace](https://docs.docker.com/engine/containers/run/#cgroup-namespace)
