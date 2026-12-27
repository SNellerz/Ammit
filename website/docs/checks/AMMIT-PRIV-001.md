---
id: AMMIT-PRIV-001
title: "Privileged mode"
---

# AMMIT-PRIV-001 — Privileged mode

- **Name:** `privileged_mode`
- **Area:** `PRIV`
- **Default severity:** `CRITICAL`

## What it checks

Checks whether the container runs with Docker privileged mode enabled.

## Why it matters

Privileged mode grants near-unrestricted host capabilities and device access, making container escape likely to compromise the host.

## Remediation

Remove privileged mode and grant only the capabilities and devices the workload requires.

**Docker:** `remove --privileged`

## References

- [https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities](https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities)
