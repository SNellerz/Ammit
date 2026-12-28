---
id: AMMIT-NS-007
title: "Container namespace joined"
---

# AMMIT-NS-007 — Container namespace joined

- **Name:** `joined_container_namespace`
- **Area:** `NS`
- **Default severity:** `LOW`

## What it checks

Checks whether PID, network, or IPC namespaces are joined to another container or service.

## Why it matters

Joining another container's namespaces couples workloads and lets a compromise observe or signal the peer container.

## Remediation

Give the workload its own PID, network, and IPC namespaces.

**Docker:** `remove --pid, --network, and --ipc options that name a container`

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#pid](https://docs.docker.com/reference/cli/docker/container/run/#pid)
