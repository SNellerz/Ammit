---
id: AMMIT-NET-006
title: "Management or data port published"
---

# AMMIT-NET-006 — Management or data port published

- **Name:** `management_port_published`
- **Area:** `NET`
- **Default severity:** `MEDIUM`

## What it checks

Checks for ports commonly used by administrative and data services published beyond loopback.

## Why it matters

Databases, remote shells and control APIs are frequent targets and are rarely meant to face untrusted networks.

## Remediation

Keep the port on an internal network, or bind it to loopback.

**Docker:** `use -p 127.0.0.1:<host>:<container>`

## References

- [https://docs.docker.com/engine/network/port-publishing/](https://docs.docker.com/engine/network/port-publishing/)
