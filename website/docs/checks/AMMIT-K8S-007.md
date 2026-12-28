---
id: AMMIT-K8S-007
title: "Privileged container in the same Pod"
---

# AMMIT-K8S-007 — Privileged container in the same Pod

- **Name:** `privileged_sibling_container`
- **Area:** `K8S`
- **Default severity:** `MEDIUM`
- **Sources:** `kubernetes`

## What it checks

Checks the other containers in the Pod, including init and ephemeral containers, for privileged mode.

## Why it matters

Containers in a Pod share its network and often its volumes, so a privileged neighbour weakens them all.

## Remediation

Remove privileged mode from the other container, or move it to its own Pod.

## References

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
