---
id: mcp
title: Read-only MCP server
description: Connect local AI clients to read-only Ammit container and security tools over MCP.
sidebar_label: MCP
---

# Read-only MCP server

Run Ammit as a newline-delimited stdio MCP server:

```sh
ammit mcp
```

Configure a client to launch the binary:

```json
{
  "command": "ammit",
  "args": ["mcp"],
  "env": {
    "DOCKER_HOST": "unix:///var/run/docker.sock"
  }
}
```

Stdout is reserved for protocol messages; diagnostics use stderr.

## Tools

The server exposes 14 read-only tools: `list`, `get-config`, `scan-container`,
`scan-all`, `scan-host`, `audit`, `coverage`, `attack-paths`,
`plan-remediation`, `verify-remediation`, `compare-audits`, `explain-rule`,
`stats`, and `recommend`. Use `audit` for the canonical AI-ready report and
`coverage` when an agent only needs to decide which checks can be trusted.
Both `audit` and `coverage` accept an optional `source` argument. Set it to
`oci` with a layout directory or archive path, to `podman` to use the Podman
API configured by `CONTAINER_HOST`, or to `compose` with an optional
`selector` service name. Use `containerd` to audit through read-only `crictl`.
Kubernetes audits use `source: "kubernetes"` with optional `namespace`,
`context`, and `selector` arguments.

Tool calls cannot choose a kubeconfig or CRI endpoint, because a kubeconfig can
run commands. Set them when the server starts:

```json
{
  "command": "ammit",
  "args": ["mcp", "--kubeconfig", "/path/to/kubeconfig", "--cri-endpoint", "unix:///run/containerd/containerd.sock"]
}
```

The `attack-paths` tool accepts the same target/source arguments as `audit`
and returns a bounded graph path with stable IDs, confidence, severity, and
supporting rule IDs.
Remediation tools remain read-only: `plan-remediation` produces a source-aware
plan, `verify-remediation` compares a current audit with a local baseline,
and `compare-audits` computes stable fingerprint differences.
The generated standards and conformance schemas, plus standards documentation,
are available as MCP resources.

Every tool is annotated read-only. Runtime API clients perform inspection-only
requests, and command-backed collectors invoke read-only `crictl`, `kubectl`, or
Compose rendering commands. No MCP tool starts, stops, creates, removes, or
changes workloads.

## Resources and secrets

Rule documentation and generated version 1 JSON schemas are available as MCP
resources. Use stable `AMMIT-<AREA>-<NNN>` identifiers in agent workflows.

`get-config` applies the normal
[environment masking controls](../reference/environment), including strict
masking and allow/deny lists. Masking is a heuristic, so treat the result as
sensitive.
