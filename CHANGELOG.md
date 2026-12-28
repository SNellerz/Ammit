# Changelog

All notable changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- Stable, automation-oriented security reporting work has begun.
- Reproducible `v*` releases with matrix binaries, checksums, SPDX SBOMs,
  keyless signatures, SLSA provenance, multi-architecture GHCR images, an
  integrity-checking installer, and a Homebrew formula template.
- `ammit version --format json` build metadata.
- Fifteen rules: `CMD-001`, `DEV-005`, `ENV-002`, `ENV-003`, `HOST-009`,
  `K8S-001` to `K8S-006`, `NET-005`, `NET-006`, `RES-004`, and `USER-002`.
- Rules can be limited to the sources they apply to; `ammit rules` lists them.
- Twenty conformance cases for the new rules and evidence.
- Fourteen more rules: `CMD-002`, `CMD-003`, `ENV-004` to `ENV-006`,
  `HOST-010`, `K8S-007` to `K8S-009`, `MOUNT-011`, `NS-008`, `PRIV-002`,
  `RES-005`, and `SECOPT-008`.
- NIST CSF 2.0 and SP 800-53 mappings for every rule, with a table that links
  outcomes, controls, and rules in the standards documentation.
- Conformance cases for daemon checks, using a single `info.json` fixture, and
  a test that every rule has a case that triggers it.

### Changed

- Ruleset `2026.12.2`. New findings such as `NET-005` and `RES-004` can change
  verdicts and `--fail-on` results for containers that passed before.
- The container image runs as an unprivileged UID.
- CVE scanning targets the immutable image ID of the running container.
- The MCP tools no longer accept `kubeconfig` or `endpoint`; pass
  `--kubeconfig` and `--cri-endpoint` to `ammit mcp` instead.
- SARIF output is a single run with physical locations and omits unknown
  findings.
- The Docker API version is negotiated up to 1.52, and `DOCKER_CERT_PATH` and
  `DOCKER_TLS_VERIFY` are honoured.
- Release signatures are Sigstore bundles (`*.sigstore.json`); verifying them
  needs cosign v3 or later.
- Baseline flags are rejected where they were previously ignored.

### Fixed

- containerd capabilities beyond the default set are reported; previously a
  container with `CAP_SYS_ADMIN` produced no finding.
- Compose logging, sysctl, cgroup namespace, CPU, and device cgroup settings are
  evaluated instead of being read and dropped.
- Kubernetes sysctls, `procMount`, and the `spc_t` SELinux type are evaluated.
- `ENV-001` no longer reports `*_FILE` variables, which hold a path.
- Attack paths recognise the k3s and cri-dockerd sockets, and engine sockets in
  user directories such as rootless Docker.
- CIS Docker Benchmark 1.7 numbers in rule references and mappings, most of which
  pointed to the wrong recommendation. Mappings with no matching CIS
  recommendation, and incorrect OWASP and SLSA mappings, were corrected or removed.
- Compose `use_api_socket` is reported as an engine socket mount.
- Virtio, Xen, mapped, and other host disks are reported by `DEV-003`; they were
  rated as generic low-severity devices.
- `NS-007` covers IPC namespaces and Compose `service:` references.
- `SECOPT-007` and `RT-001` are evaluated for Podman instead of being skipped.
- `NODE_TLS_REJECT_UNAUTHORIZED`, `PWD`, `OLDPWD`, and `SSH_AUTH_SOCK` are no
  longer treated as secrets.
- A target starting with `-` can no longer be passed to `kubectl` as a flag.
- `config` and `get-config` mask credentials in URLs and command arguments.
- `verify-remediation` no longer reports findings hidden by a severity filter,
  or never re-checked, as remediated.
- `audit --min-severity` no longer bypasses `--fail-on` or changes the verdict.
- Baseline diffs compare every finding of a rule and report fixed findings as
  resolved.
- `--image-max-age`, `--policy`, and `--source` are honoured by the commands
  that previously ignored or rejected them.
- The MCP server accepts `_meta` and `clientInfo.title`.
- Container networks whose names begin with `host` are no longer treated as
  Docker host-network mode.
- The Go module path now matches the GitHub repository casing.
- Container builder and Trivy base images are pinned by digest, with Dependabot
  enabled for Docker updates.
