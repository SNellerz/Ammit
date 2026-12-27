---
id: AMMIT-HOST-008
title: "Swarm mode active"
---

# AMMIT-HOST-008 — Swarm mode active

- **Name:** `swarm_active`
- **Area:** `HOST`
- **Default severity:** `LOW`

## What it checks

Reports when daemon Swarm mode is active.

## Why it matters

Swarm managers expand daemon privileges and attack surface; activation should be intentional.

## Remediation

Leave Swarm mode if orchestration is not required and the node is not a manager.

## References

- [CIS Docker Benchmark 6.3](CIS Docker Benchmark 6.3)
