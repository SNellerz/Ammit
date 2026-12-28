---
id: AMMIT-K8S-005
title: "HostPath volume mounted"
---

# AMMIT-K8S-005 — HostPath volume mounted

- **Name:** `host_path_volume`
- **Area:** `K8S`
- **Default severity:** `MEDIUM`
- **Sources:** `kubernetes`

## What it checks

Checks for hostPath volumes at paths that AMMIT-MOUNT-001 does not already treat as sensitive.

## Why it matters

Any hostPath ties the Pod to node files, survives the Pod, and is forbidden by the Baseline Pod Security Standard.

## Remediation

Use a persistent, projected, or ephemeral volume instead of hostPath.

## References

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
