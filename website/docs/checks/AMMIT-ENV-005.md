---
id: AMMIT-ENV-005
title: "Engine API used without TLS"
---

# AMMIT-ENV-005 — Engine API used without TLS

- **Name:** `unprotected_engine_endpoint`
- **Area:** `ENV`
- **Default severity:** `HIGH`

## What it checks

Checks DOCKER_HOST for a TCP endpoint used without DOCKER_TLS_VERIFY.

## Why it matters

An engine that accepts this connection gives the same control to anyone else who can reach it.

## Remediation

Use SSH or mutual TLS for the engine, or remove engine access from the container.

## References

- [https://docs.docker.com/engine/security/protect-access/](https://docs.docker.com/engine/security/protect-access/)
