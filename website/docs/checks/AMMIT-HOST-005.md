---
id: AMMIT-HOST-005
title: "Legacy cgroup version"
---

# AMMIT-HOST-005 — Legacy cgroup version

- **Name:** `legacy_cgroup_version`
- **Area:** `HOST`
- **Default severity:** `MEDIUM`

## What it checks

Checks whether the daemon uses cgroup v2.

## Why it matters

Cgroup v2 provides a unified hierarchy and improved resource controls.

## Remediation

Enable cgroup v2 in the operating system and kernel configuration.

## References

- [https://docs.docker.com/config/containers/runmetrics/](https://docs.docker.com/config/containers/runmetrics/)
