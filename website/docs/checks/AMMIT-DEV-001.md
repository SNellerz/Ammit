---
id: AMMIT-DEV-001
title: "Host device exposed"
---

# AMMIT-DEV-001 — Host device exposed

- **Name:** `host_device_exposed`
- **Area:** `DEV`
- **Default severity:** `LOW`

## What it checks

Checks whether host devices are passed into the container.

## Why it matters

Direct device access broadens the kernel and hardware attack surface and can bypass filesystem isolation.

## Remediation

Remove device passthrough unless the workload strictly requires it.

**Docker:** `remove --device <device>`

## References

- [https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
