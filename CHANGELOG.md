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

### Fixed

- Container networks whose names begin with `host` are no longer treated as
  Docker host-network mode.
- The Go module path now matches the GitHub repository casing.
- Container builder and Trivy base images are pinned by digest, with Dependabot
  enabled for Docker updates.
