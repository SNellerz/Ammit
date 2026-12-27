---
id: AMMIT-HOST-004
title: "Default seccomp unavailable"
---

# AMMIT-HOST-004 — Default seccomp unavailable

- **Name:** `seccomp_default_unavailable`
- **Area:** `HOST`
- **Default severity:** `HIGH`

## What it checks

Checks whether Docker reports a default seccomp profile.

## Why it matters

Docker's default seccomp profile blocks dangerous system calls unavailable to isolated applications.

## Remediation

Run on a kernel with seccomp and enable Docker's default seccomp profile.

## References

- [CIS Docker Benchmark 2.14](CIS Docker Benchmark 2.14)
