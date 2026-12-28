---
id: AMMIT-CMD-001
title: "Credential in the command line"
---

# AMMIT-CMD-001 — Credential in the command line

- **Name:** `credential_in_command_line`
- **Area:** `CMD`
- **Default severity:** `HIGH`

## What it checks

Checks the entrypoint and arguments for literal passwords, tokens, or credential-bearing URLs.

## Why it matters

Command lines are visible through inspection APIs and to any process that can read the process table.

## Remediation

Pass a path to a mounted secret file instead of the secret value.

## References

- [https://docs.docker.com/engine/swarm/secrets/](https://docs.docker.com/engine/swarm/secrets/)
