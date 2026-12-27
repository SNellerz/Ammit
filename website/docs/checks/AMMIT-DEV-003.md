---
id: AMMIT-DEV-003
title: "Host block device exposed"
---

# AMMIT-DEV-003 — Host block device exposed

- **Name:** `block_device_exposed`
- **Area:** `DEV`
- **Default severity:** `HIGH`

## What it checks

Checks host device passthrough for this risk tier.

## Why it matters

Raw block devices can disclose or overwrite host data.

## Remediation

Remove the host device mapping unless the workload has a strict, reviewed requirement.

**Docker:** `remove --device <device>`

## References

- [https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
