---
id: AMMIT-K8S-009
title: "Pod tolerates control-plane nodes"
---

# AMMIT-K8S-009 — Pod tolerates control-plane nodes

- **Name:** `control_plane_toleration`
- **Area:** `K8S`
- **Default severity:** `LOW`
- **Sources:** `kubernetes`

## What it checks

Checks for a toleration that lets the Pod run on nodes with the control-plane taint.

## Why it matters

A container that escapes on a control-plane node can reach cluster credentials and state.

## Remediation

Remove the toleration, or name only the taints that the workload needs.

## References

- [https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/](https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/)
