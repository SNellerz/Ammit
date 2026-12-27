---
id: AMMIT-DEV-004
title: "Virtual device exposed"
---

# AMMIT-DEV-004 — Virtual device exposed

- **Name:** `virtual_device_exposed`
- **Area:** `DEV`
- **Default severity:** `MEDIUM`

## What it checks

Checks host device passthrough for this risk tier.

## Why it matters

Virtual devices broaden access to host acceleration and filesystem interfaces.

## Remediation

Remove the host device mapping unless the workload has a strict, reviewed requirement.

**Docker:** `remove --device <device>`

## References

- [https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
