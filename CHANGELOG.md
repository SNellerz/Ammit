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

### Changed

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
