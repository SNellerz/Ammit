---
id: quickstart
title: Quickstart
description: Install Ammit, connect it to Docker, and complete your first container scan in minutes.
---

# Quickstart

This guide gets a local operator from installation to a useful security verdict.
For more context and troubleshooting, continue with
[your first scan](guides/first-scan).

## Install a verified release

```sh
curl -fsSL https://raw.githubusercontent.com/SNellerz/Ammit/main/install.sh | bash
```

The script verifies `SHA256SUMS` before installing. To also verify the keyless
GitHub Actions signature with `cosign` v3 or later, pipe into
`AMMIT_VERIFY_SIGNATURE=1 bash` instead.

An alternative Go-based installation is:

```sh
go install github.com/SNellerz/Ammit/cmd/ammit@latest
```

## Build native binary

```sh
CGO_ENABLED=0 go build -trimpath \
  -ldflags="-s -w -X main.version=$(git describe --tags --always) -X main.commit=$(git rev-parse HEAD) -X main.build_date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o ammit ./cmd/ammit
./ammit ls
```

Run `ammit version --format json-compact` to inspect the version, commit,
build date, Go version, ruleset version, and schema version.

## Run the first scan

```sh
ammit ls
ammit scan my-target-container
ammit all my-target-container
```

Apply policy once the results are understood:

```sh
ammit scan my-target-container --fail-on HIGH --no-pass
```

## Build container image

```sh
docker build -t ammit:latest .
```

The default target is the minimal scratch image. To include an explicitly
pinned Trivy CLI for `--cve`, build and use the `ammit-trivy` target:

```sh
docker build --target ammit-trivy -t ammit:trivy .
```

Release builds publish `ghcr.io/snellerz/ammit:<version>` and
`ghcr.io/snellerz/ammit-trivy:<version>` multi-architecture images with
signatures and provenance attestations.

## Run as sidecar

```sh
docker run --rm \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ammit:latest all my-target-container
```

## Namespace-sharing run

```sh
docker run --rm \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  --network=container:my-target \
  --pid=container:my-target \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ammit:latest net my-target
```

The image runs as UID 65532. Add the Docker socket's numeric group so it can
read the bind-mounted socket without running ammit as root.
