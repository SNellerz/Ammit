---
id: ci
title: Use Ammit in CI
description: Gate CI with stable Ammit findings, reviewable policy, JSON output, and SARIF.
sidebar_label: CI and policy
---

# Use Ammit in CI

## Fail on your agreed threshold

```sh
ammit audit --all \
  --format json-compact \
  --fail-on HIGH \
  --no-pass
```

Exit code `20` means the scan completed and found a policy-violating result.
Operational failures use the documented `10`–`12` range or exit `1`.

## Publish SARIF

In GitHub Actions, exit code `20` stops the job, so the upload step needs
`if: always()`:

```yaml
- name: Audit containers
  run: ammit audit --all --format sarif --fail-on HIGH --no-pass > ammit.sarif

- name: Upload SARIF
  if: always()
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: ammit.sarif
```

The job needs the `security-events: write` permission.

SARIF uses stable rule metadata and partial fingerprints suitable for
code-scanning uploads. Compose and OCI results point at the audited file;
runtime targets use an `ammit/<name>` placeholder path. Unknown findings are
omitted because they are missing evidence, not detected problems.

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
  "$IMAGE" audit --all --format json-compact --fail-on HIGH
```

Pin the image and verify its release metadata during bootstrap.

## Track change across runs

```sh
ammit audit api --save-baseline before.json --format json-compact
ammit audit api --baseline before.json --format json-compact
```

Baseline diffs distinguish new, resolved, changed, and unchanged findings
without treating suppression or unknown evidence as remediation. Findings are
matched by rule and identifying evidence, so a second added capability or CVE
appears as new. Baselines include findings hidden by `--min-severity`.
