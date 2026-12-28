---
id: AMMIT-ENV-006
title: "Remote debugger enabled by environment"
---

# AMMIT-ENV-006 — Remote debugger enabled by environment

- **Name:** `debug_listener_environment`
- **Area:** `ENV`
- **Default severity:** `HIGH`

## What it checks

Checks NODE_OPTIONS and the Java option variables for debuggers that listen on every interface.

## Why it matters

These debug protocols have no authentication, so anyone who can connect can run code in the container.

## Remediation

Remove the debug option, or bind it to loopback and connect through a tunnel.

## References

- [https://nodejs.org/en/learn/getting-started/debugging](https://nodejs.org/en/learn/getting-started/debugging)
