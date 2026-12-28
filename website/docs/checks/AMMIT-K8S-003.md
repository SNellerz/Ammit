---
id: AMMIT-K8S-003
title: "Seccomp profile not set"
---

# AMMIT-K8S-003 — Seccomp profile not set

- **Name:** `seccomp_profile_not_set`
- **Area:** `K8S`
- **Default severity:** `MEDIUM`
- **Sources:** `kubernetes`

## What it checks

Checks that a Linux container sets a seccomp profile on the Pod or container. AMMIT-SECOPT-002 reports an explicit Unconfined profile.

## Why it matters

Without a declared profile, system call filtering depends on node configuration that the Pod cannot guarantee.

## Remediation

Set securityContext.seccompProfile.type to RuntimeDefault or Localhost.

## References

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
