---
id: AMMIT-MOUNT-010
title: "Shared mount propagation"
---

# AMMIT-MOUNT-010 — Shared mount propagation

- **Name:** `shared_mount_propagation`
- **Area:** `MOUNT`
- **Default severity:** `HIGH`

## What it checks

Checks bind mounts for shared or rshared mount propagation.

## Why it matters

Shared mount propagation allows mount events to cross the container boundary and can expose host paths.

## Remediation

Use rprivate or a non-propagating mount where possible.

**Docker:** `set bind-propagation=rprivate`

## References

- [https://docs.docker.com/engine/storage/bind-mounts/#configure-bind-propagation](https://docs.docker.com/engine/storage/bind-mounts/#configure-bind-propagation)
