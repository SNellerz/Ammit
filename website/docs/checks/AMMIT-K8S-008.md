---
id: AMMIT-K8S-008
title: "Pod runs in the default namespace"
---

# AMMIT-K8S-008 — Pod runs in the default namespace

- **Name:** `default_namespace`
- **Area:** `K8S`
- **Default severity:** `LOW`
- **Sources:** `kubernetes`

## What it checks

Checks whether the Pod runs in the namespace named default.

## Why it matters

Policies, quotas, and permissions apply per namespace, and unrelated workloads tend to collect in default.

## Remediation

Run the workload in a namespace of its own with suitable policies.

## References

- [https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/](https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/)
