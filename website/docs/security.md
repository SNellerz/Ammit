---
id: security
title: Security Model
description: Understand Ammit's container checks, daemon checks, CVE integration, access boundaries, and release provenance.
---

# Security Model

Ammit combines runtime evidence with explicit security rules. The CLI and MCP
server are inspection-only: no tool mutates container or Docker daemon state.

Canonical audits also include coverage, confidence, unknowns, and bounded
attack paths. Missing evidence is never silently interpreted as a pass.

Use the [security-check catalogue](checks) to browse individual rules, stable
IDs, remediation, and severity.

## Built-in configuration checks

- Privileged mode, host or joined PID/network/IPC/UTS/user/cgroup namespaces, and host networking.
- Root-user execution, including `root:<group>` and `0:<gid>` forms.
- `--cap-add ALL`, dangerous Linux capabilities, and explicit `NET_RAW`.
- Sensitive host paths including runtime sockets, Kubernetes and etcd state, host binaries/libraries, logs and shadow files. `/var/run` and `/run` are normalized.
- Tiered host device pass-through, shared mount propagation, PID/memory/OOM limits, and protected runtime paths.
- Disabled logging, explicit sysctls, AppArmor availability, mutable/old images, and secret-looking environment keys.
- Disabled kernel hardening: `seccomp=unconfined`, `apparmor=unconfined`, `label=disable`, `systempaths=unconfined`.
- Read-only rootfs and no-new-privileges posture.
- Ports exposed on all interfaces.

Named volumes are not reported as host mounts; only `bind` mounts are evaluated.

## Daemon checks

`ammit host` evaluates rootless mode, user namespace remapping, live restore,
seccomp, cgroup v2, experimental features, insecure registries, and active
Swarm mode from `/info`.

## Optional Trivy image scanning

- Enable via `--cve` on `scan` or `all`.
- Uses Trivy when available on PATH.
- The default `--trivy-scanners vuln` finds package vulnerabilities. Add
  `secret` and/or `misconfig` as a comma-separated list to enable those scans.
- `--trivy-severity HIGH,CRITICAL` filters scanner output.
- `--trivy-timeout 5m` controls the Trivy subprocess timeout.
- `--trivy-offline` passes `--skip-db-update --offline-scan`, so the required
  vulnerability database must already exist in the cache.
- Continues gracefully if Trivy is missing.

Trivy is currently used by the Docker `scan`/`all` compatibility path and
Docker `audit`. Other source adapters expose unsupported image-scanning
capabilities explicitly.

## Remediation and baselines

Remediation planning and verification are read-only. A plan describes source
specific configuration changes and verification steps but does not apply them.
`verify-remediation` distinguishes remediated, still active, not verifiable,
target changed, and error outcomes. It ignores severity display filters, and
reports not verifiable when it cannot show that a missing finding was checked,
such as a CVE when no image scan ran. Baselines use canonical fingerprints and
are not treated as a suppression or acceptance mechanism.

## Standards and conformance

Standards mappings identify related controls and include review confidence;
they do not claim certification. The public synthetic conformance corpus is
run with `ammit conformance --strict` and validates source normalization,
coverage, expected statuses, and attack-path counts without real secrets.

The minimal image target is `ammit`; it does not contain Trivy. The
`ammit-trivy` target includes an explicitly pinned Trivy CLI in `PATH` and uses
the same unprivileged UID 65532:

```sh
docker build --target ammit-trivy -t ammit:trivy .
```

Treat `ammit:trivy` as the capability tag for Trivy-enabled scans, and release
tags such as `ammit:<release>` as the reproducible ammit version. Avoid relying
on a third-party `latest` tag for either CLI.

Official releases attach an SPDX SBOM and SLSA provenance to the binaries and
publish multi-architecture GHCR images with keyless cosign signatures and
registry attestations. `install.sh` verifies the SHA-256 manifest and can
optionally verify the release signature with cosign.

## Brand verdict language

- `DEVOURED` maps to critical findings.
- `WORTHY` maps to pass findings.
