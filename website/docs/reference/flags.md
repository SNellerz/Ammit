---
id: flags
title: CLI flags
description: Complete reference for Ammit global and scan flags.
sidebar_label: CLI flags
---

# CLI flags

Flags can appear before or after the command and target:

```sh
ammit scan api --cve
ammit --cve scan api
```

| Flag | Purpose |
|---|---|
| `-H, --host <endpoint>` | Select the Docker endpoint |
| `--no-color` | Disable ANSI color |
| `--format <format>` | `text`, `json`, `json-compact`, or `sarif` |
| `--json` | Alias for `--format json` |
| `--policy <path>` | Load an explicit policy file |
| `--all` | Scan every container with `scan` |
| `--min-severity <level>` | Hide lower-impact findings |
| `--no-pass` | Omit passing checks |
| `--fail-on <level>` | Exit `20` for an active finding at or above the threshold |
| `--cve` | Add Trivy image scanning to `scan` and `all` |
| `--trivy-scanners <list>` | Enable `vuln`, `secret`, and/or `misconfig` |
| `--trivy-timeout <duration>` | Set the Trivy subprocess timeout |
| `--trivy-offline` | Disable database updates and use offline mode |
| `--trivy-severity <list>` | Filter Trivy severities |
| `--timeout <duration>` | Set the Docker API request timeout |
| `--image-max-age <duration>` | Set the maximum accepted image age |
| `--watch` | Stream live `stats` output |
| `--watch-interval <duration>` | Set the live statistics interval |
| `-h, --help` | Show help |
| `-v, --version` | Show release metadata |

For the authoritative machine-readable help contract:

```sh
ammit --format json help
```
