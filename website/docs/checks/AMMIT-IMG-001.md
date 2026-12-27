---
id: AMMIT-IMG-001
title: "Mutable or untagged image"
---

# AMMIT-IMG-001 — Mutable or untagged image

- **Name:** `mutable_image_tag`
- **Area:** `IMG`
- **Default severity:** `MEDIUM`

## What it checks

Checks for latest or untagged container image references.

## Why it matters

Mutable references make deployments difficult to reproduce and may silently pull changed content.

## Remediation

Use an explicit immutable version tag.

## References

- [https://docs.docker.com/reference/cli/docker/image/tag/](https://docs.docker.com/reference/cli/docker/image/tag/)
