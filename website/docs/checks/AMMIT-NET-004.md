---
id: AMMIT-NET-004
title: "Host gateway mapping"
---

# AMMIT-NET-004 — Host gateway mapping

- **Name:** `host_gateway_mapping`
- **Area:** `NET`
- **Default severity:** `INFO`

## What it checks

Reports extra host mappings that resolve host-gateway.

## Why it matters

A host-gateway mapping makes the daemon host reachable from the container and should be explicitly reviewed.

## Remediation

Remove host-gateway mappings unless the workload explicitly requires daemon-host access.

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#add-host](https://docs.docker.com/reference/cli/docker/container/run/#add-host)
