---
id: AMMIT-USER-002
title: "Runs with the root group"
---

# AMMIT-USER-002 — Runs with the root group

- **Name:** `root_group_membership`
- **Area:** `USER`
- **Default severity:** `LOW`

## What it checks

Checks whether a non-root user has group 0 or the docker group as a primary or supplementary group.

## Why it matters

Files on images and host mounts are often writable by group 0, and the docker group can control the engine.

## Remediation

Run with a dedicated non-zero group and remove root or docker supplementary groups.

**Docker:** `add --user <uid>:<gid>`

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#group-add](https://docs.docker.com/reference/cli/docker/container/run/#group-add)
