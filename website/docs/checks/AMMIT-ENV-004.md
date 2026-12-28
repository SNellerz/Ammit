---
id: AMMIT-ENV-004
title: "TLS verification disabled by environment"
---

# AMMIT-ENV-004 — TLS verification disabled by environment

- **Name:** `tls_verification_disabled`
- **Area:** `ENV`
- **Default severity:** `MEDIUM`

## What it checks

Checks for variables that turn off certificate checks in Node.js, Python, Git, npm, or Vault.

## Why it matters

Without certificate checks, anyone on the network path can read or change the traffic.

## Remediation

Remove the variable and add the required CA certificate instead.

## References

- [https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue](https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue)
- [https://git-scm.com/docs/git#Documentation/git.txt-GITSSLNOVERIFY](https://git-scm.com/docs/git#Documentation/git.txt-GITSSLNOVERIFY)
