---
id: AMMIT-K8S-002
title: "Pod uses the host user namespace"
---

# AMMIT-K8S-002 — Pod uses the host user namespace

- **Name:** `host_users_enabled`
- **Area:** `K8S`
- **Default severity:** `LOW`
- **Sources:** `kubernetes`

## What it checks

Checks whether the Pod opts in to its own user namespace with hostUsers: false.

## Why it matters

In the host user namespace, UID 0 in the container is UID 0 on the node if isolation fails.

## Remediation

Set hostUsers: false where the nodes and workload support user namespaces.

## References

- [https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/](https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/)
