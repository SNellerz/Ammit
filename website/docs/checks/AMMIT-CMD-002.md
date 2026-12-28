---
id: AMMIT-CMD-002
title: "Remote debugger enabled by the command"
---

# AMMIT-CMD-002 — Remote debugger enabled by the command

- **Name:** `debug_listener_command`
- **Area:** `CMD`
- **Default severity:** `HIGH`

## What it checks

Checks the command line for Node.js, Java, Python, and Go debuggers that listen on every interface.

## Why it matters

These debug protocols have no authentication, so anyone who can connect can run code in the container.

## Remediation

Remove the debug option, or bind it to loopback and connect through a tunnel.

## References

- [https://nodejs.org/en/learn/getting-started/debugging](https://nodejs.org/en/learn/getting-started/debugging)
