---
id: AMMIT-IMG-003
title: "Old container image"
---

# AMMIT-IMG-003 — Old container image

- **Name:** `old_image`
- **Area:** `IMG`
- **Default severity:** `LOW`

## What it checks

Checks image creation age against a configured maximum.

## Why it matters

Old images are more likely to miss security patches and rebuilt base layers.

## Remediation

Rebuild and redeploy the image from maintained, patched base images.

## References

- [https://docs.docker.com/develop/security-best-practices/](https://docs.docker.com/develop/security-best-practices/)
