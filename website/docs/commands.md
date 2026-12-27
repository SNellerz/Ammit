---
id: commands
title: Command Reference
description: Overview of Ammit commands for diagnostics, security scanning, automation, and MCP.
---

# Command Reference

## Usage

```text
ammit [flags] <command> [target] [flags]
```

Flags may be placed before or after the command and target, so `ammit scan my-api --cve` and `ammit --cve scan my-api` are equivalent.

`diff` is the only command that takes two positional paths. Most other commands
accept zero or one target.

## Commands

| Command | Purpose |
|---|---|
| `ammit ls` | List target containers |
| `ammit config <target>` | Show image, env, mounts, capabilities, limits, restart policy |
| `ammit net <target>` | Show network mode, attached networks, bindings, live counters |
| `ammit stats <target>` | Show CPU, memory, block I/O, and network usage |
| `ammit recommend <target>` | Show tuning recommendations |
| `ammit audit [target]` | Run the canonical audit with coverage, confidence, and unknowns |
| `ammit audit --source oci <path>` | Audit an OCI layout or archive without a runtime daemon |
| `ammit audit --source podman <target>` | Audit a Podman container through its API |
| `ammit audit --source compose <file>` | Audit normalized Compose services |
| `ammit audit --source containerd <target>` | Audit CRI containers through read-only `crictl` |
| `ammit audit --source kubernetes <pod>` | Audit Kubernetes pod containers through read-only `kubectl` |
| `ammit attack-paths <target>` | Explain evidence-backed paths to host or cluster impact |
| `ammit diff <before> <after>` | Compare saved audit baselines |
| `ammit plan-remediation <target> --finding ID` | Plan a source-aware remediation without mutation |
| `ammit verify-remediation <target> --finding ID --baseline <file>` | Verify a finding after remediation |
| `ammit standards` | List standards mappings and confidence |
| `ammit conformance --strict` | Validate the public synthetic corpus |
| `ammit scan [target]` | Scan one container, or all containers when omitted/with `--all` |
| `ammit host` | Scan Docker daemon and host security posture |
| `ammit all <target>` | Run config, net, stats, recommend, scan in one pass |
| `ammit rules` | List the registered security checks and stable rule metadata |
| `ammit explain <rule>` | Explain a security check by stable ID or name |
| `ammit mcp` | Run the read-only newline-delimited MCP server on stdio |
| `ammit version` | Show release, commit, build, Go, ruleset, and schema metadata |
| `ammit help` | Show usage |

## Common workflows

```sh
# Diagnose one running workload
ammit all api

# Apply a CI policy across every target
ammit scan --all --format sarif --fail-on HIGH --no-pass

# Produce a compact result for an AI client
ammit audit api --format ai
ammit audit --source oci ./image-layout --format ai
ammit audit --source podman api --format ai
ammit audit --source compose compose.yaml --selector api --format ai
ammit audit --source containerd api --format ai
ammit audit --source kubernetes api-abc --namespace prod --selector app=api --format ai
ammit attack-paths api --format json-compact
ammit audit api --save-baseline baseline.json --format json-compact
ammit verify-remediation api --baseline baseline.json --finding AMMIT-PRIV-001 --format json-compact
ammit standards --format json-compact
ammit conformance --strict

# Discover or explain stable rule metadata
ammit rules --format json
ammit explain AMMIT-PRIV-001 --format json
```

## Focused references

- [CLI flags](reference/flags)
- [Policy files](reference/policy)
- [Environment variables](reference/environment)
- [Exit codes and errors](reference/exit-codes)
- [JSON automation](json-automation)
- [MCP server](guides/mcp)

## Output selection

Use `text` for an interactive operator view. Use `json` when you need rendered
text and typed data in the same envelope, `json-compact` for automation, `ai`
for a compact AI-oriented audit, and `sarif` for code-scanning integrations.
Canonical audit findings may use `status: "unknown"` when a source cannot
provide the evidence required by that rule.

`ai` is accepted for `audit` and `attack-paths`. `sarif` is accepted for
`audit`, `scan`, `host`, and `all`. `conformance` emits its validation report
directly rather than wrapping it in the standard envelope.

Source support:

- Docker and Podman targets may use `--all`.
- OCI audits require one layout or archive.
- Compose audits all services unless `--selector` selects one.
- containerd and Kubernetes support a target or `--all`.
- `--source` accepts `docker`, `podman`, `oci`, `compose`, `containerd`, or
  `kubernetes` with `audit`, `attack-paths`, `plan-remediation`, and
  `verify-remediation`. The remediation commands need a single target.

```sh
ammit version --format json-compact
ammit audit api --format ai
ammit scan api --format json-compact
```

Structured CLI help exposes the authoritative command, flag, output, and exit
contract:

```sh
ammit --format json help
```
