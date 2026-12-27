# ammit

![Ammit wordmark](assets/branding/ammit_wordmark_lockup.svg)

**Weigh every container. Devour the unworthy.**

ammit is a lightweight container diagnostics and security CLI for runtime,
cluster, and image artifact targets. It inspects configuration, coverage,
attack paths, performance metrics, and security risk from one static binary
with no third-party Go dependencies.

## Why ammit

- Minimal operational footprint: static binary, scratch-compatible image, no runtime service.
- Fast operator loop: list, inspect, measure, recommend, and scan from one command surface.
- Security-first diagnostics: built-in misconfiguration checks plus optional
  Docker Trivy scans.
- Automation-ready: stable JSON envelopes, typed data payloads, deterministic error and exit codes.

## Table of contents

- [Capabilities](#capabilities)
- [Quickstart](#quickstart)
- [Command reference](#command-reference)
- [MCP server](#mcp-server)
- [Streaming mode](#streaming-mode)
- [JSON and automation](#json-and-automation)
- [Security model](#security-model)
- [Brand system](#brand-system)
- [Architecture notes](#architecture-notes)
- [Roadmap](#roadmap)

## Documentation site

This repository now includes a full Docusaurus site under [website](website).

### Run locally

```sh
cd website
npm install
npm run start
```

### Build locally

```sh
cd website
npm run build
npm run serve
```

### GitHub Pages deployment

Deployment is configured via [deploy-docs.yml](.github/workflows/deploy-docs.yml).

To enable publishing:

1. In repository settings, open **Pages**.
2. Set **Source** to **GitHub Actions**.
3. Push to `main` (or run the workflow manually).

Expected site URL:

- `https://snellerz.github.io/Ammit/`

## Capabilities

| Command | Purpose |
|---|---|
| `ammit ls` | List target containers |
| `ammit config <target>` | Show image, env, mounts, capabilities, limits, restart policy |
| `ammit net <target>` | Show network mode, attached networks, bindings, live traffic counters |
| `ammit stats <target>` | Show CPU, memory, block I/O, and network usage |
| `ammit recommend <target>` | Produce tuning and resilience recommendations |
| `ammit audit [target]` | Run the canonical security audit with coverage, confidence, and unknowns |
| `ammit audit --source oci <layout-or-archive>` | Audit an OCI image without a container daemon |
| `ammit audit --source podman <target>` | Audit a Podman container through its compatible API |
| `ammit audit --source compose <file>` | Audit normalized Compose services without inspecting live containers |
| `ammit audit --source containerd <target>` | Audit containerd/CRI containers through read-only `crictl` |
| `ammit audit --source kubernetes <pod>` | Audit Kubernetes pod containers through read-only `kubectl` |
| `ammit attack-paths <target>` | Derive evidence-backed paths to host or cluster impact |
| `ammit standards` | List standards mappings for stable rule IDs |
| `ammit conformance --strict` | Validate the public synthetic source corpus |
| `ammit audit <target> --save-baseline <file>` | Save a stable, redacted audit baseline |
| `ammit diff <before> <after>` | Compare baseline files |
| `ammit plan-remediation <target> --finding ID` | Produce a source-aware fix plan without mutating anything |
| `ammit verify-remediation <target> --finding ID --baseline <file>` | Re-audit and verify remediation |
| `ammit scan [target]` | Run security checks for one container, or every container when omitted/`--all` |
| `ammit host` | Scan Docker daemon and host security posture |
| `ammit all <target>` | Run config, net, stats, recommend, and scan in one pass |
| `ammit mcp` | Serve read-only inspection and security tools over MCP stdio |

## Quickstart

### Install a release

```sh
curl -fsSL https://raw.githubusercontent.com/SNellerz/Ammit/main/install.sh | bash
```

The installer always checks the downloaded binary against the release
`SHA256SUMS`. To additionally verify the keyless Sigstore signature, install
`cosign` v3 or later and pipe into `AMMIT_VERIFY_SIGNATURE=1 bash`. Pre-built Linux, macOS, and Windows
bare binaries cover amd64 and arm64; versioned GHCR images are published as
`ghcr.io/snellerz/ammit` and `ghcr.io/snellerz/ammit-trivy`.

### Build a native binary

```sh
CGO_ENABLED=0 go build -trimpath \
  -ldflags="-s -w -X main.version=$(git describe --tags --always) -X main.commit=$(git rev-parse HEAD) -X main.build_date=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  -o ammit ./cmd/ammit
./ammit ls
```

`ammit version --format json` reports the release version, commit, UTC build
date, Go version, ruleset version, and JSON schema version.

### Develop

```sh
go test -race ./...
go vet ./... && go run honnef.co/go/tools/cmd/staticcheck@latest ./...
```

CI runs gofmt, build, vet, staticcheck, tests, govulncheck, a multi-arch image build and the docs build on every push and pull request ([ci.yml](.github/workflows/ci.yml)).

### Build a container image

```sh
docker build -t ammit:latest .
```

### Run as a sidecar

```sh
docker run --rm \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ammit:latest all my-target-container
```

### Inspect in shared target namespaces

```sh
docker run --rm \
  --group-add "$(stat -c %g /var/run/docker.sock)" \
  --network=container:my-target \
  --pid=container:my-target \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  ammit:latest net my-target
```

The image runs as UID 65532. The supplemental group grants access to the
Docker socket without running ammit as root.

## Command reference

```text
USAGE:
    ammit [flags] <command> [target] [flags]

FLAGS (may appear before or after the command):
    -H, --host string              Docker host (default: $DOCKER_HOST or unix socket)
        --no-color                 Disable coloured output
        --format string            text, json, json-compact, ai, or sarif (default: text)
        --json                     Alias for --format json
        --policy path              Policy file (default: ./.ammit.json, then XDG config)
        --all                      Audit or scan all supported targets
        --min-severity severity    Hide findings below CRITICAL, HIGH, MEDIUM, LOW, or INFO
        --no-pass                  Omit passing checks
        --fail-on severity         Exit 20 when a finding meets this severity threshold
        --cve                      In scan/all, also run CVE scan via trivy
        --trivy-scanners list      Trivy scanners: vuln,secret,misconfig (default: vuln)
        --trivy-timeout duration   Trivy scan timeout (default: 5m)
        --trivy-offline            Skip Trivy database updates and scan offline
        --trivy-severity list      Limit Trivy findings to severities
        --timeout duration         Runtime API and helper CLI timeout (default: 30s)
        --image-max-age duration   Maximum image age in scan/all (default: 180d)
        --source string            Audit source: docker, podman, oci, compose, containerd, or kubernetes
        --selector string          Select one Compose service or Kubernetes label selector
        --cri-endpoint string      CRI runtime endpoint
        --namespace string         Kubernetes namespace
        --context string           Kubernetes context
        --kubeconfig string        Kubernetes kubeconfig path
        --baseline path            Compare an audit with a saved baseline
        --save-baseline path       Save a schema-versioned audit baseline
        --finding ID               Finding to plan or verify
        --conformance path         Select the public conformance corpus
        --strict                   Fail if conformance cases fail
        --watch                    Stream live stats (stats command only)
        --watch-interval duration  Refresh interval for --watch (default: 2s)
    -h, --help                     Show help
    -v, --version                  Show version
```

### Security policy

`audit`, `attack-paths`, `plan-remediation`, `verify-remediation`, `scan`,
`scan --all`, `all`, and `host` load `--policy <path>`, then
`./.ammit.json`, then `$XDG_CONFIG_HOME/ammit/policy.json` (falling back to
`$HOME/.config/ammit/policy.json`). A command-line `--fail-on` overrides the
file's `fail_on`.

```json
{
  "version": 1,
  "fail_on": "HIGH",
  "ignore": [
    {
      "id": "AMMIT-MOUNT-001",
      "reason": "CI runner needs the Docker socket",
      "expires": "2027-01-01",
      "targets": ["ci-*"]
    }
  ],
  "severity_overrides": {
    "AMMIT-NET-001": "INFO"
  }
}
```

Suppressed findings remain in JSON with `status: "suppressed"` and their
reason, expiry, and source. They do not fail policy or appear as active SARIF
results. An expired suppression reactivates its finding and emits
`AMMIT-POLICY-001`.

### Environment variables

| Variable | Effect |
|---|---|
| `DOCKER_HOST` | Daemon address: `unix:///path/to/docker.sock`, `tcp://host:port`, or `https://host:port` |
| `CONTAINER_HOST` | Podman API address used by `--source podman` |
| `NO_COLOR` | Disable coloured output |
| `AMMIT_INSECURE_DOCKER_HOST=1` | Allow plain-HTTP `tcp://` / `http://` hosts (blocked by default) |
| `DOCKER_CERT_PATH` | Directory holding `ca.pem`, `cert.pem`, and `key.pem` for a TLS daemon |
| `DOCKER_TLS_VERIFY` | Use TLS certificates from `~/.docker` when `DOCKER_CERT_PATH` is unset |
| `AMMIT_MASK_ENV=strict` | Mask every environment value in `config` output unless allow-listed |
| `AMMIT_ENV_MASK=A,B` | Always mask these environment keys |
| `AMMIT_ENV_UNMASK=C,D` | Never mask these environment keys |

By default, values whose key contains `SECRET`, `PASSWORD`, `TOKEN`, `KEY`, `CREDENTIAL`, `PASSWD`, `PWD`, `PRIVATE`, `AUTH`, `SESSION`, `COOKIE`, `DSN`, `DATABASE_URL` or `CONNECTION_STRING` are masked, as are credentials in URLs and secret-looking command arguments. This is a heuristic, so treat `config` output as sensitive. Legacy `CDEBUG_*` spellings of the `AMMIT_*` variables are still honoured.

## MCP server

Run `ammit mcp` as a local stdio server. The transport is newline-delimited
JSON-RPC 2.0: stdout contains protocol messages only, while process diagnostics
use stderr.

```json
{"command":"ammit","args":["mcp"],"env":{"DOCKER_HOST":"unix:///var/run/docker.sock"}}
```

The server exposes 14 read-only tools: `list`, `get-config`, `scan-container`,
`scan-all`, `scan-host`, `audit`, `coverage`, `attack-paths`,
`plan-remediation`, `verify-remediation`, `compare-audits`, `explain-rule`,
`stats`, and `recommend`. `audit` is the canonical AI-oriented report;
`coverage` returns observation domains and unknowns without the full finding
set.
It also exposes generated version-1 schemas, standards metadata, and rule
documentation as MCP resources. Tool inputs use closed JSON Schemas; tool results
include JSON text plus a typed `structuredContent` payload. A kubeconfig or CRI
endpoint is chosen when the server starts (`ammit mcp --kubeconfig <path>`,
`--cri-endpoint <endpoint>`), never by a tool call.

Canonical audit reports distinguish `observed`, `inferred`, `absent`, and
unsupported evidence. A rule whose required inputs are unavailable is emitted
with `status: "unknown"` rather than a false pass or failure.

The MCP server never starts, stops, creates, removes, or changes containers. Its
Docker client performs GET requests only. Sensitive environment values use the
same masking policy as the `config` command, including strict and allow/deny
list environment controls.

## Streaming mode

Use watch mode for continuous live metrics when debugging pressure, leaks, or throttling behavior.

```sh
ammit stats my-target --watch
ammit stats my-target --watch --watch-interval 1s
```

Notes:

- `--watch` is valid only with `stats`.
- `--watch` requires text output.
- `--watch-interval` must be greater than `0`.
- Press Ctrl+C to stop; ammit exits cleanly with status `0`.

## JSON and automation

For machine consumers, choose `--format json`, `--format json-compact`,
`--format ai`, or `--format sarif`. `--json` remains an alias for
`--format json`.

```sh
ammit --json ls
ammit audit my-api --format ai
ammit audit --source oci ./image-layout --format ai
ammit audit --source podman api --format ai
ammit audit --source compose compose.yaml --selector api --format ai
ammit audit --source containerd api --format ai
ammit audit --source kubernetes api-abc --namespace prod --format ai
ammit attack-paths api --format json-compact
ammit audit api --save-baseline before.json --format json-compact
ammit verify-remediation api --finding AMMIT-PRIV-001 --baseline before.json --format json-compact
ammit standards --format json-compact
ammit conformance --strict
ammit --json config my-api
ammit --json scan my-api --cve
ammit scan --all --format sarif --fail-on HIGH --no-pass
```

Most command JSON output uses an envelope whose `output` field is the rendered
text and `data` is the typed payload from the same collection. `ai` output is a
standalone compact audit/path document, and `conformance` emits a standalone
validation report.

Envelope shape:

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
  "data": {
    "config_summary": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 0}
  }
}
```

When `ok` is `false`, `error` is present:

```json
{
  "ok": false,
  "error": {
    "code": "AMMIT_E_TARGET_NOT_FOUND",
    "message": "no container matching \"api\""
  }
}
```

Stable error codes:

- `AMMIT_E_INVALID_FLAGS`
- `AMMIT_E_UNKNOWN_COMMAND`
- `AMMIT_E_TARGET_REQUIRED`
- `AMMIT_E_TARGET_NOT_FOUND`
- `AMMIT_E_TARGET_AMBIGUOUS`
- `AMMIT_E_DOCKER_HOST`
- `AMMIT_E_DOCKER_CONNECT`
- `AMMIT_E_DOCKER_API`

Exit codes are deterministic for CI, scripts, and chatops wrappers:

| Exit | Meaning |
|---|---|
| `0` | Success (also after Ctrl+C in `--watch`) |
| `1` | Internal error |
| `2` | Invalid flags |
| `3` | Unknown command |
| `4` | Target required |
| `5` | Target not found |
| `6` | Target ambiguous |
| `10` | Bad Docker host |
| `11` | Cannot connect to Docker |
| `12` | Docker API error |
| `20` | Policy failed (`AMMIT_E_POLICY_FAILED`) |
| `130` | Interrupted |

## Security model

Built-in checks run without external tools:

- Privileged mode, host or joined PID/network/IPC/UTS/user/cgroup namespaces, and host networking.
- Root-user execution posture (`USER` unset, `root`, `0`, or any `root:<group>` / `0:<gid>` form).
- `--cap-add ALL`, dangerous Linux capabilities, and explicit `NET_RAW`.
- Sensitive host bind mounts, including Docker, containerd, CRI-O, Podman and k3s sockets, Kubernetes/etcd data, host binaries and libraries. `/var/run` and `/run` are normalized, and routine benign mounts are ignored.
- Device pass-through tiered by severity, shared/rshared mount propagation, PID/memory/OOM limits, and runtime path protection.
- Disabled logging, explicit sysctls, AppArmor availability, mutable or old image references, and secret-looking environment keys.
- Daemon posture: rootless mode, userns-remap, live restore, seccomp, cgroup v2, experimental features, insecure registries, and active Swarm.
- Disabled kernel hardening: `seccomp=unconfined`, `apparmor=unconfined`, `label=disable`, `systempaths=unconfined`.
- Read-only root filesystem and no-new-privileges posture.
- Public bind exposure on all interfaces.

Use `ammit host` for Docker daemon-only checks. `--image-max-age` accepts Go durations or day
suffixes such as `90d`.

Optional CVE mode:

- Add `--cve` to Docker `scan`, `audit`, or `all`.
- Uses Trivy if available on PATH.
- `--trivy-scanners` selects `vuln`, `secret`, and/or `misconfig`; the default is `vuln`.
- `--trivy-severity` accepts a comma-separated Trivy severity filter.
- `--trivy-timeout` bounds the Trivy subprocess independently of the Docker API timeout.
- `--trivy-offline` adds `--skip-db-update --offline-scan` for an already-populated cache.
- Falls back gracefully when Trivy is absent.

The default `ammit` image is the dependency-free scratch image. Build the
`ammit-trivy` target for `--cve` support inside a container:

```sh
docker build --target ammit-trivy -t ammit:trivy .
```

Use `ghcr.io/snellerz/ammit:<release>` to choose an ammit release, or
`ghcr.io/snellerz/ammit-trivy:<release>` for the image that bundles
Trivy. Releases publish cosign signatures, SPDX SBOMs, and GitHub SLSA build
provenance. The bundled Trivy and Go builder releases are pinned by image
digest in the Dockerfile.

Both images run as UID 65532, so Docker socket access still uses
`--group-add "$(stat -c %g /var/run/docker.sock)"`.

Verdict labels in terminal output follow brand language:

- `DEVOURED` maps to critical findings.
- `WORTHY` maps to pass findings.

## Brand system

Brand assets included in this repository:

- Brand system sheet: [assets/branding/ammit_brand_system_sheet.html](assets/branding/ammit_brand_system_sheet.html)
- Wordmark lockup: [assets/branding/ammit_wordmark_lockup.svg](assets/branding/ammit_wordmark_lockup.svg)

Core palette:

- Obsidian: `#14110E`
- Judgment gold: `#C8972E`
- Ma'at parchment: `#E9DCC0`
- Heart crimson: `#A32D2D`

## Source support

- Docker and Podman use read-only compatible Engine APIs.
- OCI layouts and archives are parsed directly without a daemon.
- Compose uses rendered `docker compose config --format json`; Ammit does not
  parse arbitrary YAML itself.
- containerd/CRI uses read-only `crictl` commands.
- Kubernetes uses read-only `kubectl` JSON; Secret values are not returned.
- Artifact and declaration sources explicitly report runtime-only checks as
  unknown or not requested.

## Architecture notes

- Source collectors produce a normalized snapshot with observations, confidence,
  coverage, and provenance.
- Registered rules consume Docker compatibility data and normalized evidence.
- Audit output feeds baselines, attack paths, remediation verification, AI,
  SARIF, and MCP consumers.
- The implementation is standard-library-only and maintains deterministic
  ordering for machine consumers.
- Generated schemas, rule pages, standards pages, and MCP resources derive from
  the same registered Go types.

## License

Distributed under the Apache License 2.0. See [LICENSE](LICENSE).
