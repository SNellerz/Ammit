---
id: AMMIT-HOST-010
title: "Resource limits cannot be enforced"
---

# AMMIT-HOST-010 — Resource limits cannot be enforced

- **Name:** `resource_limits_unenforced`
- **Area:** `HOST`
- **Default severity:** `MEDIUM`

## What it checks

Checks daemon warnings for missing memory or CPU limit support.

## Why it matters

Containers can show a configured limit that the kernel does not apply.

## Remediation

Enable the memory and CPU cgroup controllers; rootless mode needs systemd and cgroup v2.

## References

- [https://docs.docker.com/engine/containers/resource_constraints/](https://docs.docker.com/engine/containers/resource_constraints/)
