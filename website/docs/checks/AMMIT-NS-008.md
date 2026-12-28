---
id: AMMIT-NS-008
title: "Shareable IPC namespace"
---

# AMMIT-NS-008 — Shareable IPC namespace

- **Name:** `shareable_ipc_namespace`
- **Area:** `NS`
- **Default severity:** `LOW`
- **Sources:** `compose`, `docker`

## What it checks

Checks whether other containers may join the container's IPC namespace.

## Why it matters

A container that joins can read and change this container's shared memory.

## Remediation

Use a private IPC namespace unless another container needs shared memory.

**Docker:** `use --ipc=private`

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#ipc](https://docs.docker.com/reference/cli/docker/container/run/#ipc)
