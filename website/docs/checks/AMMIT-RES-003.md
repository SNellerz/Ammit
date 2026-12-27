---
id: AMMIT-RES-003
title: "No memory limit"
---

# AMMIT-RES-003 — No memory limit

- **Name:** `no_memory_limit`
- **Area:** `RES`
- **Default severity:** `LOW`

## What it checks

Checks whether the container has a finite memory limit.

## Why it matters

An unlimited container can consume host memory and trigger broader service degradation.

## Remediation

Set a memory limit based on measured workload needs.

**Docker:** `add --memory <size>`

## References

- [CIS Docker Benchmark 5.10](CIS Docker Benchmark 5.10)
