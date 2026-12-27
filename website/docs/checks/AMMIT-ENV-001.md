---
id: AMMIT-ENV-001
title: "Secret-looking environment variable"
---

# AMMIT-ENV-001 — Secret-looking environment variable

- **Name:** `secret_environment_variable`
- **Area:** `ENV`
- **Default severity:** `HIGH`

## What it checks

Checks environment variable keys for names that commonly contain credentials or tokens.

## Why it matters

Secrets in container environment variables can be exposed through inspection APIs, process metadata, and crash reports.

## Remediation

Inject secrets at runtime using a secret store or mounted file rather than environment variables.

## References

- [https://docs.docker.com/engine/swarm/secrets/](https://docs.docker.com/engine/swarm/secrets/)
