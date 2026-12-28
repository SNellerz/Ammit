---
id: AMMIT-SECOPT-008
title: "Writable cgroups"
---

# AMMIT-SECOPT-008 — Writable cgroups

- **Name:** `writable_cgroups`
- **Area:** `SECOPT`
- **Default severity:** `MEDIUM`

## What it checks

Checks for the writable-cgroups security option.

## Why it matters

Writable cgroup files let the container manage its own control groups, which are normally read-only.

## Remediation

Remove writable-cgroups unless the workload is a reviewed container manager.

**Docker:** `remove --security-opt writable-cgroups=true`

## References

- [https://github.com/moby/moby/blob/master/daemon/daemon_unix.go](https://github.com/moby/moby/blob/master/daemon/daemon_unix.go)
