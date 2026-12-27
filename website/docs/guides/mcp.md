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

The server exposes read-only tools for `list`, `get-config`, `scan-container`,
`scan-all`, `scan-host`, `explain-rule`, `stats`, and `recommend`.

Every tool is annotated read-only. The Docker client performs GET requests and
does not expose start, stop, create, remove, or mutation tools.

## Resources and secrets

Rule documentation and generated version 1 JSON schemas are available as MCP
resources. Use stable `AMMIT-<AREA>-<NNN>` identifiers in agent workflows.

`get-config` applies the normal
[environment masking controls](../reference/environment), including strict
masking and allow/deny lists.
