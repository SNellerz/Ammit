---
id: AMMIT-IMG-002
title: "Image not digest-pinned"
---

# AMMIT-IMG-002 — Image not digest-pinned

- **Name:** `image_not_digest_pinned`
- **Area:** `IMG`
- **Default severity:** `LOW`

## What it checks

Checks whether the container reference and image metadata identify a content digest.

## Why it matters

Digest pinning prevents an image tag from resolving to different content between deployments.

## Remediation

Run an image reference pinned by sha256 digest.

## References

- [https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest](https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest)
