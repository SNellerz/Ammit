---
id: AMMIT-CAP-004
title: "NET_RAW capability added"
---

# AMMIT-CAP-004 — NET_RAW capability added

- **Name:** `net_raw_capability_added`
- **Area:** `CAP`
- **Default severity:** `MEDIUM`

## What it checks

Checks for explicit addition of CAP_NET_RAW.

## Why it matters

NET_RAW permits packet spoofing and raw network probing that can facilitate lateral movement.

## Remediation

Remove NET_RAW unless raw packet access is strictly required.

**Docker:** `remove --cap-add NET_RAW`

## References

- [https://man7.org/linux/man-pages/man7/capabilities.7.html](https://man7.org/linux/man-pages/man7/capabilities.7.html)
