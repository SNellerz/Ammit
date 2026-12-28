---
id: AMMIT-LOG-001
title: "Container logs disabled"
---

# AMMIT-LOG-001 — Container logs disabled

- **Name:** `logs_disabled`
- **Area:** `LOG`
- **Default severity:** `LOW`

## What it checks

Checks for Docker's logging driver being explicitly disabled.

## Why it matters

Discarded logs remove audit trails and make incident response substantially harder.

## Remediation

Select a logging driver that stores or forwards container logs.

**Docker:** `replace --log-driver=none`

## References

- [https://docs.docker.com/engine/logging/configure/](https://docs.docker.com/engine/logging/configure/)
