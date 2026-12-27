---
id: AMMIT-CAP-002
title: "Dangerous capability added"
---

# AMMIT-CAP-002 — Dangerous capability added

- **Name:** `dangerous_capability_added`
- **Area:** `CAP`
- **Default severity:** `HIGH`

## What it checks

Checks for added Linux capabilities that can materially affect the host.

## Why it matters

Administrative, tracing, module, raw I/O, reboot, and BPF capabilities substantially widen the kernel attack surface.

## Remediation

Remove unnecessary dangerous capabilities; add only the minimum capability the service needs.

**Docker:** `remove --cap-add <capability>`

## References

- [https://man7.org/linux/man-pages/man7/capabilities.7.html](https://man7.org/linux/man-pages/man7/capabilities.7.html)
