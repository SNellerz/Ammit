---
id: environment
title: Environment variables
description: Reference for Docker, output, access, and environment-value masking variables.
sidebar_label: Environment variables
---

# Environment variables

| Variable | Purpose |
|---|---|
| `DOCKER_HOST` | Docker socket or remote daemon endpoint |
| `AMMIT_INSECURE_DOCKER_HOST=1` | Explicitly allow plain HTTP Docker hosts |
| `DOCKER_CERT_PATH` | Directory holding `ca.pem`, `cert.pem`, and `key.pem` for a TLS daemon |
| `DOCKER_TLS_VERIFY` | Use TLS certificates from `~/.docker` when `DOCKER_CERT_PATH` is unset |
| `AMMIT_MASK_ENV=strict` | Mask every non-empty environment value |
| `AMMIT_ENV_MASK=A,B` | Keys to always mask |
| `AMMIT_ENV_UNMASK=C,D` | Keys to never mask |
| `NO_COLOR` | Disable ANSI colour |
| `XDG_CONFIG_HOME` | Base directory for user policy discovery |

## Default masking

Ammit masks values whose key looks secret-related, including names containing
`SECRET`, `PASSWORD`, `TOKEN`, `KEY`, `CREDENTIAL`, `PASSWD`, `PWD`, `PRIVATE`,
`AUTH`, `SESSION`, `COOKIE`, `DSN`, `DATABASE_URL`, or `CONNECTION_STRING`. In
other values and in the entrypoint and command it also masks credentials inside
URLs, secret-looking assignments and flags, and `Authorization` headers.

Masking applies to CLI `config` output and the MCP `get-config` tool. It reduces
accidental disclosure, but it is a heuristic: treat the output as sensitive and
keep secrets out of process environments and arguments.

## Strict masking

```sh
AMMIT_MASK_ENV=strict ammit config api --format json-compact
```

Strict mode is the recommended default for support bundles and agent workflows
that must not reveal environment values.

## Podman endpoint

`CONTAINER_HOST` selects the Podman-compatible API endpoint when auditing with
`--source podman`. If unset, Ammit uses
`$XDG_RUNTIME_DIR/podman/podman.sock`, then the rootful
`/run/podman/podman.sock` fallback. SSH endpoints are rejected; expose a local
API socket or TCP endpoint instead.

`CONTAINER_RUNTIME_ENDPOINT` may be used by `crictl` to select the containerd
or CRI socket. Kubernetes resolution inherits the normal `KUBECONFIG` behavior
from `kubectl`.
