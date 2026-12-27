---
id: AMMIT-HOST-003
title: "Live restore disabled"
---

# AMMIT-HOST-003 — Live restore disabled

- **Name:** `live_restore_disabled`
- **Area:** `HOST`
- **Default severity:** `MEDIUM`

## What it checks

Checks whether daemon live restore is enabled.

## Why it matters

Live restore limits disruption during daemon upgrades or restarts.

## Remediation

Enable live-restore in the daemon configuration when compatible with orchestration.

## References

- [CIS Docker Benchmark 2.13](CIS Docker Benchmark 2.13)
