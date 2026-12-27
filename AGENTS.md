# Agent guide

Ammit is a zero-dependency Go CLI for inspecting and judging Docker container security.

## Install and invoke

```bash
go install github.com/SNellerz/Ammit/cmd/ammit@latest
ammit --format json-compact scan api
```

Release metadata is available without Docker:
`ammit version --format json-compact`. Official releases include checksums,
SPDX SBOMs, keyless signatures, and SLSA provenance.

Run non-interactively with an explicit output format. JSON goes to stdout; errors use a JSON envelope on stderr when `--json`, `--format json`, or `--format json-compact` is selected. `rules` and `explain` do not require a Docker daemon.

## Stable machine interface

- Schema version: `1`
- Rule IDs: stable `AMMIT-<AREA>-<NNN>` values. Use IDs rather than titles or detail strings.
- Rule catalogue: `ammit rules --format json`
- Rule explanation: `ammit explain AMMIT-PRIV-001 --format json`
- Structured CLI help: `ammit --format json help`
- Schemas: `schemas/v1/*.schema.json`, with an `envelope` schema plus each command payload.
- Published base URL: `https://raw.githubusercontent.com/SNellerz/Ammit/main/schemas/v1/`
- MCP: run `ammit mcp` as a newline-delimited JSON-RPC 2.0 stdio server. MCP stdout is protocol-only.

The MCP tools are `list`, `get-config`, `scan-container`, `scan-all`,
`scan-host`, `explain-rule`, `stats`, and `recommend`. They are read-only by
construction: Docker calls are GET-only. `get-config` applies the normal
environment masking policy to every returned environment value. MCP resources
include the Phase 6 schemas and per-rule documentation.

JSON output is additive until 1.0. A finding's `severity` is its stable default impact and `status` indicates `fail`, `pass`, `info`, `suppressed`, or `error`.

## Exit codes

Use the structured help's `data.exit_codes` as the source of truth. The most important policy result is exit `20`: the scan succeeded, but at least one active finding met `--fail-on`. Docker connection and API errors use `11` and `12`; invalid CLI use is `2`.

## Example

```json
{"schema_version":"1","tool":"ammit","ok":true,"command":"explain","target":"AMMIT-PRIV-001","data":{"id":"AMMIT-PRIV-001","name":"privileged_mode","severity":"CRITICAL"}}
```

## Development

Run `gofmt -w .`, `go generate ./...`, and `go test -race ./...`. Generated schemas and check documentation are committed. Do not edit `schemas/v1`, `website/docs/checks`, or `website/docs/schemas.md` by hand. Keep the implementation stdlib-only; do not add release work unless requested separately.
