---
id: ci
title: Use Ammit in CI
description: Gate CI with stable Ammit findings, reviewable policy, JSON output, and SARIF.
sidebar_label: CI and policy
---

# Use Ammit in CI

## Fail on your agreed threshold

```sh
ammit scan --all \
  --format json-compact \
  --fail-on HIGH \
  --no-pass
```

Exit code `20` means the scan completed and found a policy-violating result.
Operational failures use the documented `10`–`12` range or exit `1`.

## Publish SARIF

```sh
ammit scan --all \
  --format sarif \
  --fail-on HIGH \
  --no-pass > ammit.sarif
```

SARIF uses stable rule metadata and partial fingerprints suitable for
code-scanning uploads.

## Keep exceptions reviewable

Commit an [`.ammit.json` policy](../reference/policy) with:

- a documented reason for every suppression,
- an expiry date,
- the narrowest practical target glob,
- severity overrides only when deployment context changes the effective risk.

## Pin production evidence

```sh
IMAGE=ghcr.io/snellerz/ammit:<version>
docker run --rm \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  "$IMAGE" scan --all --format json-compact --fail-on HIGH
```

Pin the image and verify its release metadata during bootstrap.
