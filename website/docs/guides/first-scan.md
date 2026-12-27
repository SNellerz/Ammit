---
id: first-scan
title: Run your first scan
description: Inspect a local Docker container and understand the first Ammit security report.
sidebar_label: Your first scan
---

# Run your first scan

## 1. Confirm Docker access

```sh
docker ps
ammit ls
```

If `docker ps` works but `ammit ls` cannot connect, check the
[Docker access guide](docker-access).

## 2. Inspect the container

Replace `api` with a container ID, exact name, or unique name prefix:

```sh
ammit config api
ammit net api
ammit stats api
ammit recommend api
```

Use `ammit all api` to collect the complete operator view in one command.

## 3. Run the security checks

```sh
ammit audit api
```

`audit` is the canonical AI-ready command and reports coverage and unknown
checks. Legacy `scan` remains available for compatibility. Every result has a
stable ID such as `AMMIT-PRIV-001`. Use it for policy,
triage, and links to generated rule documentation:

```sh
ammit explain AMMIT-PRIV-001
```

## 4. Add a policy gate

```sh
ammit audit api --fail-on HIGH
```

A completed scan returns exit code `20` when an active finding meets the
threshold. The scan itself remains successful, which is reflected as
`"ok": true` in JSON output. See [policy files](../reference/policy) before
adding suppressions.

## 5. Share structured evidence

```sh
ammit audit api --format ai
ammit audit api --format json-compact
ammit audit api --format sarif --fail-on HIGH
```
