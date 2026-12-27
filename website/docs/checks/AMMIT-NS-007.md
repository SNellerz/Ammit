---
id: AMMIT-NS-007
title: "Container namespace joined"
---

# AMMIT-NS-007 — Container namespace joined

- **Name:** `joined_container_namespace`
- **Area:** `NS`
- **Default severity:** `LOW`

## What it checks

Checks whether PID or network namespaces are joined to another container.

## Why it matters

Joining another container's namespaces couples workloads and lets a compromise observe or signal the peer container.

## Remediation

Give the workload its own PID and network namespaces.

**Docker:** `remove --pid=container:... and --network=container:...`

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#pid](https://docs.docker.com/reference/cli/docker/container/run/#pid)
