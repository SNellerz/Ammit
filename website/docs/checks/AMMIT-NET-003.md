---
id: AMMIT-NET-003
title: "All exposed ports published"
---

# AMMIT-NET-003 — All exposed ports published

- **Name:** `publish_all_ports`
- **Area:** `NET`
- **Default severity:** `LOW`

## What it checks

Checks whether Docker publishes every image-declared port.

## Why it matters

Publishing all ports can unintentionally expose internal or administrative services.

## Remediation

Publish only required ports and bind them explicitly.

**Docker:** `remove --publish-all`

## References

- [CIS Docker Benchmark 5.13](CIS Docker Benchmark 5.13)
