---
id: AMMIT-HOST-002
title: "User namespace remapping disabled"
---

# AMMIT-HOST-002 — User namespace remapping disabled

- **Name:** `userns_remap_disabled`
- **Area:** `HOST`
- **Default severity:** `HIGH`

## What it checks

Checks daemon support for user namespace remapping.

## Why it matters

User namespace remapping maps container root to an unprivileged daemon-host UID.

## Remediation

Enable daemon-wide userns-remap for containers that do not explicitly override it.

## References

- [CIS Docker Benchmark 2.9](CIS Docker Benchmark 2.9)
