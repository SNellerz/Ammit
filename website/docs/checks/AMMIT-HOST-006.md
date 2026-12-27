---
id: AMMIT-HOST-006
title: "Experimental daemon features"
---

# AMMIT-HOST-006 — Experimental daemon features

- **Name:** `experimental_daemon`
- **Area:** `HOST`
- **Default severity:** `MEDIUM`

## What it checks

Checks for experimental Docker daemon features.

## Why it matters

Experimental features have a larger compatibility and security regression surface in production.

## Remediation

Disable experimental features on production daemons.

## References

- [CIS Docker Benchmark 2.17](CIS Docker Benchmark 2.17)
