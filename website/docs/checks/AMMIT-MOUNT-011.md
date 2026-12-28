---
id: AMMIT-MOUNT-011
title: "Host credentials mounted"
---

# AMMIT-MOUNT-011 — Host credentials mounted

- **Name:** `host_credentials_mounted`
- **Area:** `MOUNT`
- **Default severity:** `HIGH`

## What it checks

Checks bind mounts for SSH, cloud, Kubernetes, registry, and package-manager credentials.

## Why it matters

A compromised container can use these credentials against other systems, even when the mount is read-only.

## Remediation

Remove the mount and give the workload its own short-lived, narrowly scoped credential.

**Docker:** `remove --mount or -v for the credential path`

## References

- [https://docs.docker.com/engine/storage/bind-mounts/](https://docs.docker.com/engine/storage/bind-mounts/)
