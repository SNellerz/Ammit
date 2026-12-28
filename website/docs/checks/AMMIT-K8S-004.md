---
id: AMMIT-K8S-004
title: "Pod shares one process namespace"
---

# AMMIT-K8S-004 — Pod shares one process namespace

- **Name:** `shared_process_namespace`
- **Area:** `K8S`
- **Default severity:** `LOW`
- **Sources:** `kubernetes`

## What it checks

Checks whether containers in the Pod share a process namespace.

## Why it matters

Containers can view and signal each other's processes, so compromising one weakens the others.

## Remediation

Remove shareProcessNamespace unless a sidecar needs process access.

## References

- [https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/](https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/)
