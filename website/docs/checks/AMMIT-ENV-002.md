---
id: AMMIT-ENV-002
title: "Credential embedded in an environment value"
---

# AMMIT-ENV-002 — Credential embedded in an environment value

- **Name:** `credential_in_environment_value`
- **Area:** `ENV`
- **Default severity:** `HIGH`

## What it checks

Checks variables whose names look harmless for literal credentials in their values, such as a password in a URL.

## Why it matters

Connection strings are readable through inspection APIs and process metadata, and are missed by checks on variable names.

## Remediation

Remove the credential from the value and supply it from a mounted secret file.

## References

- [https://docs.docker.com/engine/swarm/secrets/](https://docs.docker.com/engine/swarm/secrets/)
