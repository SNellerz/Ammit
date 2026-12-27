---
id: AMMIT-USER-001
title: "Runs as root"
---

# AMMIT-USER-001 — Runs as root

- **Name:** `non_root_user`
- **Area:** `USER`
- **Default severity:** `HIGH`

## What it checks

Checks whether the image or container configuration selects a non-root UID.

## Why it matters

A workload running as UID 0 starts with the highest in-container privileges and can turn many container escapes into root access on the host.

## Remediation

Set an unprivileged USER in the image or start the container with a non-root UID.

**Docker:** `add --user <uid>:<gid>`

## References

- [https://docs.docker.com/build/building/best-practices/#user](https://docs.docker.com/build/building/best-practices/#user)
