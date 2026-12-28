---
id: AMMIT-HOST-009
title: "Docker API exposed without client authentication"
---

# AMMIT-HOST-009 — Docker API exposed without client authentication

- **Name:** `daemon_api_unprotected`
- **Area:** `HOST`
- **Default severity:** `CRITICAL`

## What it checks

Checks daemon warnings for a TCP API listener without TLS or without client certificate verification.

## Why it matters

Anyone who can reach an unauthenticated Docker API has the equivalent of root on the host.

## Remediation

Remove the TCP listener, use SSH, or require mutual TLS with --tlsverify.

## References

- [https://docs.docker.com/engine/security/protect-access/](https://docs.docker.com/engine/security/protect-access/)
