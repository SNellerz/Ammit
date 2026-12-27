---
id: AMMIT-MOUNT-001
title: "Sensitive host path mounted"
---

# AMMIT-MOUNT-001 — Sensitive host path mounted

- **Name:** `sensitive_host_mount`
- **Area:** `MOUNT`
- **Default severity:** `HIGH`

## What it checks

Checks bind mounts for sensitive host files, directories, sockets, and runtimes.

## Why it matters

Sensitive bind mounts expose host configuration or security-critical control sockets to an isolated workload.

## Remediation

Remove the sensitive bind mount or replace it with a narrowly scoped, non-sensitive volume.

**Docker:** `remove --mount or -v for the sensitive source`

## References

- [https://docs.docker.com/engine/storage/bind-mounts/](https://docs.docker.com/engine/storage/bind-mounts/)
