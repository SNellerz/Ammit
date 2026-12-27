---
id: json-automation
title: JSON and Automation
description: Integrate Ammit through stable JSON envelopes, SARIF output, schemas, and error codes.
---

# JSON and Automation

Use `--format json`, `--format json-compact`, `--format ai`, or `--format sarif` for machine
consumption. `--json` remains an alias for `--format json`.

```sh
ammit --json ls
ammit --json config my-api
ammit --json scan my-api --cve
ammit audit api --format ai
ammit scan --all --format sarif --fail-on HIGH
```

## Envelope

```json
{
  "schema_version": "1",
  "generated_at": "2026-12-27T17:00:00Z",
  "tool": "ammit",
  "version": "0.1.0",
  "ok": true,
  "command": "scan",
  "target": "my-api",
  "output": "...human-readable output...",
  "data": {}
}
```

JSON compact mode omits the rendered `output` field. Scan reports include
`provenance` (container/image/daemon/version timestamps) and a `verdict`.
When `--fail-on` is configured, `data.policy` records the threshold and result.

SARIF 2.1.0 contains registered rule metadata, results, logical container
locations, and stable `partialFingerprints` suitable for code-scanning upload.

## Error format

```json
{
  "ok": false,
  "error": {
    "code": "AMMIT_E_TARGET_NOT_FOUND",
    "message": "no container matching \"api\""
  }
}
```

## Stable error codes

- `AMMIT_E_INVALID_FLAGS`
- `AMMIT_E_UNKNOWN_COMMAND`
- `AMMIT_E_TARGET_REQUIRED`
- `AMMIT_E_TARGET_NOT_FOUND`
- `AMMIT_E_TARGET_AMBIGUOUS`
- `AMMIT_E_DOCKER_HOST`
- `AMMIT_E_DOCKER_CONNECT`
- `AMMIT_E_DOCKER_API`
- `AMMIT_E_POLICY_FAILED`
