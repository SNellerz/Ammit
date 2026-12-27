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

## Commands

| Command | Purpose |
|---|---|
| `ammit ls` | List target containers |
| `ammit config <target>` | Show image, env, mounts, capabilities, limits, restart policy |
| `ammit net <target>` | Show network mode, attached networks, bindings, live counters |
| `ammit stats <target>` | Show CPU, memory, block I/O, and network usage |
| `ammit recommend <target>` | Show tuning recommendations |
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
text and typed data in the same envelope, `json-compact` for automation, and
`sarif` for code-scanning integrations.

```sh
ammit version --format json-compact
ammit scan api --format json-compact
```

Structured CLI help exposes the authoritative command, flag, output, and exit
contract:

```sh
ammit --format json help
```
