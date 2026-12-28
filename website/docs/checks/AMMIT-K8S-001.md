---
id: AMMIT-K8S-001
title: "Service account token mounted"
---

# AMMIT-K8S-001 — Service account token mounted

- **Name:** `service_account_token_mounted`
- **Area:** `K8S`
- **Default severity:** `MEDIUM`
- **Sources:** `kubernetes`

## What it checks

Checks whether a Kubernetes API token is mounted into the container.

## Why it matters

A compromised container can use the token to call the Kubernetes API with the service account's permissions.

## Remediation

Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.

## References

- [https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)
