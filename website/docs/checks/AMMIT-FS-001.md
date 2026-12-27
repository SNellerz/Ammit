---
id: AMMIT-FS-001
title: "Read-only root filesystem"
---

# AMMIT-FS-001 — Read-only root filesystem

- **Name:** `read_only_rootfs`
- **Area:** `FS`
- **Default severity:** `LOW`

## What it checks

Checks whether the container's root filesystem is writable.

## Why it matters

A read-only root filesystem limits persistence and prevents tampering with system files after a compromise.

## Remediation

Use a read-only root filesystem and explicit tmpfs mounts or volumes for required writes.

**Docker:** `add --read-only`

## References

- [https://docs.docker.com/engine/containers/run/#read-only](https://docs.docker.com/engine/containers/run/#read-only)
