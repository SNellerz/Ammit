---
id: AMMIT-SECOPT-004
title: "SELinux labeling disabled"
---

# AMMIT-SECOPT-004 — SELinux labeling disabled

- **Name:** `selinux_labeling_disabled`
- **Area:** `SECOPT`
- **Default severity:** `MEDIUM`

## What it checks

Checks for disabled SELinux container labeling or the unconfined spc_t type.

## Why it matters

Disabling SELinux labels removes host-enforced isolation policy between the container and protected resources.

## Remediation

Remove label=disable or label=type:spc_t and apply an appropriate SELinux label.

**Docker:** `remove --security-opt label=disable`

## References

- [https://docs.docker.com/engine/security/selinux/](https://docs.docker.com/engine/security/selinux/)
