---
id: docker-access
title: Connect safely to Docker
description: Configure Ammit's Docker endpoint and socket access without running it as root.
sidebar_label: Docker access
---

# Connect safely to Docker

Ammit reads container and daemon state through the Docker API. It does not
create, start, stop, or remove containers.

## Local Unix socket

```sh
docker run --rm \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ghcr.io/snellerz/ammit:<version> scan --all
```

The image runs as UID 65532. The supplemental group grants socket access without
running the Ammit process as root.

:::caution
The Docker socket is a host-control interface. Restrict access to trusted
workloads and identities.
:::

## Custom endpoints

```sh
ammit --host unix:///run/user/1000/docker.sock ls
DOCKER_HOST=tcp://docker.example:2376 ammit ls
```

`tcp://` hosts use TLS and the server certificate is always verified. For a
daemon that requires client certificates or uses a private CA, point
`DOCKER_CERT_PATH` at the directory holding `ca.pem`, `cert.pem`, and
`key.pem`:

```sh
DOCKER_HOST=tcp://docker.example:2376 \
DOCKER_CERT_PATH="$HOME/.docker" \
  ammit ls
```

Plain HTTP is blocked by default. Opt in only on an explicitly trusted network:

```sh
AMMIT_INSECURE_DOCKER_HOST=1 \
  ammit --host http://docker.local:2375 ls
```

## Troubleshooting

| Exit | Meaning | Next step |
|---|---|---|
| `10` | Invalid Docker host | Check endpoint syntax and protocol |
| `11` | Cannot connect | Verify the socket, permissions, and service |
| `12` | Docker API error | Check daemon compatibility and request timeout |

Container environment values may contain secrets. `ammit config` masks common
secret-like keys; see [environment variables](../reference/environment) for
strict masking and allow/deny controls.
