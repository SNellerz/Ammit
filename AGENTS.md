# Agent guide

Ammit is a zero-dependency Go CLI for inspecting and judging container security
across Docker, Podman, OCI, Compose, containerd/CRI, and Kubernetes.

## Install and invoke

```bash
go install github.com/SNellerz/Ammit/cmd/ammit@latest
ammit audit api --format ai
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
- OCI: `ammit audit --source oci ./image-layout --format ai` requires no Docker daemon and also accepts OCI tar archives.
- Podman: `ammit audit --source podman api --format ai` uses `CONTAINER_HOST`, an explicit `--host`, or the rootless Podman socket.
- Compose: `ammit audit --source compose compose.yaml --format ai` uses normalized `docker compose config --format json`; live-runtime settings remain unknown.
- containerd/CRI: `ammit audit --source containerd api --format ai` uses read-only `crictl`; configure a socket with `--cri-endpoint`.
- Kubernetes: `ammit audit --source kubernetes api-abc --namespace prod --format ai` uses read-only `kubectl`; Secret values are never returned.
- Attack paths: `ammit attack-paths api --format json-compact` derives bounded, evidence-backed paths; MCP exposes the same operation as `attack-paths`.
- Baselines: `ammit audit <target> --save-baseline before.json`, `ammit diff before.json after.json`, and `ammit verify-remediation <target> --baseline before.json --finding ID`.
- Standards/conformance: use stable rule IDs, `ammit standards --format json-compact`, and the synthetic `test/conformance/corpus.json`. Mapping does not imply certification.

The MCP tools are `list`, `get-config`, `scan-container`, `scan-all`,
`scan-host`, `audit`, `coverage`, `attack-paths`, `plan-remediation`,
`verify-remediation`, `compare-audits`, `explain-rule`, `stats`, and
`recommend`. They are read-only by construction. Docker/Podman API access uses
GET-only requests. `get-config` applies the normal
environment masking policy and hides credentials in URLs and arguments; this is a
heuristic, so treat its output as sensitive. Kubeconfig and CRI endpoint are
server start-up flags (`ammit mcp --kubeconfig ... --cri-endpoint ...`), not tool
arguments. MCP resources
include generated version-1 schemas, per-rule documentation, standards, and
conformance metadata.

JSON output is additive until 1.0. A finding's `severity` is its stable default impact and `status` indicates `fail`, `pass`, `info`, `suppressed`, `error`, or `unknown`. Canonical audits use `unknown` when required evidence is unavailable; absent evidence must not be interpreted as a pass.

## Exit codes

Use the structured help's `data.exit_codes` as the source of truth. The most important policy result is exit `20`: the scan succeeded, but at least one active finding met `--fail-on`. Docker connection and API errors use `11` and `12`; invalid CLI use is `2`.

## Example

```json
{"schema_version":"1","tool":"ammit","ok":true,"command":"explain","target":"AMMIT-PRIV-001","data":{"id":"AMMIT-PRIV-001","name":"privileged_mode","severity":"CRITICAL"}}
```

## Development

Run `gofmt -w .`, `go generate ./...`, and `go test -race ./...`. Also run
`go run ./cmd/ammit conformance --strict` when changing rule or source behavior.
Generated schemas, check pages, and the standards page are committed. Do not
edit `schemas/v1`, `website/docs/checks`, `website/docs/schemas.md`, or
`website/docs/standards.md` by hand. Keep the implementation stdlib-only.
