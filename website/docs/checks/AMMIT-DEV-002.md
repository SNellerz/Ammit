---
id: AMMIT-DEV-002
title: "Kernel memory device exposed"
---

# AMMIT-DEV-002 — Kernel memory device exposed

- **Name:** `kernel_memory_device`
- **Area:** `DEV`
- **Default severity:** `CRITICAL`

## What it checks

Checks host device passthrough for this risk tier.

## Why it matters

Memory-mapped system device access can directly compromise the kernel.

## Remediation

Remove the host device mapping unless the workload has a strict, reviewed requirement.

**Docker:** `remove --device <device>`

## References

- [https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
