---
id: AMMIT-HOST-007
title: "Insecure registries configured"
---

# AMMIT-HOST-007 — Insecure registries configured

- **Name:** `insecure_registries`
- **Area:** `HOST`
- **Default severity:** `MEDIUM`

## What it checks

Checks daemon registry configuration for insecure registry CIDRs.

## Why it matters

Insecure registries can permit unauthenticated image transport and malicious image substitution.

## Remediation

Remove insecure registries and use registries with verified TLS certificates.

## References

- [CIS Docker Benchmark 2.8](CIS Docker Benchmark 2.8)
