---
id: installation
title: Install Ammit
description: Install Ammit with Go, a verified release installer, or a published container image.
---

# Install Ammit

Choose the installation method that matches your environment. The binary also
supports Podman, OCI, Compose, containerd/CRI, and Kubernetes audit sources.

## Latest Go release

```sh
go install github.com/SNellerz/Ammit/cmd/ammit@latest
```

## Verified release installer

```sh
curl -fsSL https://raw.githubusercontent.com/SNellerz/Ammit/main/install.sh | bash
```

The installer verifies the downloaded artifact against the release SHA-256
manifest. To also verify the keyless signature, install `cosign` v3 or later and
set the variable for `bash`, the process that runs the installer:

```sh
curl -fsSL https://raw.githubusercontent.com/SNellerz/Ammit/main/install.sh \
  | AMMIT_VERIFY_SIGNATURE=1 bash
```

## Published container images

The minimal image contains Ammit only:

```sh
docker run --rm ghcr.io/snellerz/ammit:<version> version
```

Use the explicitly tagged Trivy variant when a scan needs image vulnerability
analysis:

```sh
docker run --rm ghcr.io/snellerz/ammit-trivy:<version> version
```

Official images are multi-architecture and use versioned tags. Replace
`<version>` with a release version rather than relying on a mutable `latest`
tag.

## Verify the installation

```sh
ammit version
ammit version --format json-compact
```

Continue with the [first scan guide](guides/first-scan).

Non-Docker sources require the matching local interface:

- Podman API socket or `CONTAINER_HOST`
- `docker compose` for normalized Compose configuration
- `crictl` for containerd/CRI
- `kubectl` for Kubernetes
- No external runtime tool for OCI layouts or archives
