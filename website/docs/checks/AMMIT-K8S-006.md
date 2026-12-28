---
id: AMMIT-K8S-006
title: "Windows HostProcess container"
---

# AMMIT-K8S-006 — Windows HostProcess container

- **Name:** `windows_host_process`
- **Area:** `K8S`
- **Default severity:** `CRITICAL`
- **Sources:** `kubernetes`

## What it checks

Checks whether the container runs as a Windows HostProcess container.

## Why it matters

HostProcess containers run directly on the Windows node with host access, equivalent to privileged mode.

## Remediation

Remove windowsOptions.hostProcess unless the workload administers the node.

## References

- [https://kubernetes.io/docs/concepts/security/pod-security-standards/](https://kubernetes.io/docs/concepts/security/pod-security-standards/)
