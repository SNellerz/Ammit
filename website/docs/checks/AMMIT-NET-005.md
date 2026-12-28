---
id: AMMIT-NET-005
title: "Default bridge network"
---

# AMMIT-NET-005 — Default bridge network

- **Name:** `default_bridge_network`
- **Area:** `NET`
- **Default severity:** `LOW`
- **Sources:** `compose`, `docker`

## What it checks

Checks whether the container uses Docker's default bridge network.

## Why it matters

Unrelated containers on the default bridge can reach each other; Docker does not recommend it for production.

## Remediation

Attach the container to a user-defined network shared only with the services it needs.

**Docker:** `add --network <network>`

## References

- [https://docs.docker.com/engine/network/drivers/bridge/](https://docs.docker.com/engine/network/drivers/bridge/)
