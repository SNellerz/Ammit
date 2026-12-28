---
id: AMMIT-RES-005
title: "Protected from the OOM killer"
---

# AMMIT-RES-005 — Protected from the OOM killer

- **Name:** `oom_score_lowered`
- **Area:** `RES`
- **Default severity:** `LOW`
- **Sources:** `compose`, `docker`, `podman`

## What it checks

Checks for a negative OOM score adjustment.

## Why it matters

When memory runs out, the kernel then prefers to kill host services or other containers.

## Remediation

Remove the negative adjustment and set a memory limit instead.

**Docker:** `remove --oom-score-adj`

## References

- [https://docs.docker.com/engine/containers/resource_constraints/#memory](https://docs.docker.com/engine/containers/resource_constraints/#memory)
