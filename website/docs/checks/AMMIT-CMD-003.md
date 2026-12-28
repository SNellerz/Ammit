---
id: AMMIT-CMD-003
title: "Remote script executed at start"
---

# AMMIT-CMD-003 — Remote script executed at start

- **Name:** `remote_script_at_start`
- **Area:** `CMD`
- **Default severity:** `MEDIUM`

## What it checks

Checks for a command that downloads a script and pipes it straight into a shell.

## Why it matters

The code that runs is outside the image, so it is not pinned or scanned and can change between restarts.

## Remediation

Install the software in the image from a pinned, verified source.

## References

- [https://slsa.dev/spec/v1.0/threats-overview](https://slsa.dev/spec/v1.0/threats-overview)
