---
id: AMMIT-NET-002
title: "Port exposed on all interfaces"
---

# AMMIT-NET-002 — Port exposed on all interfaces

- **Name:** `port_all_interfaces`
- **Area:** `NET`
- **Default severity:** `LOW`

## What it checks

Checks published ports bound to every host interface.

## Why it matters

Binding a port to all interfaces may expose a service to untrusted networks unintentionally.

## Remediation

Bind published ports to a loopback or explicitly trusted host address when public access is not required.

**Docker:** `use -p 127.0.0.1:<host>:<container>`

## References

- [https://docs.docker.com/engine/network/port-publishing/](https://docs.docker.com/engine/network/port-publishing/)
