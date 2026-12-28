---
id: AMMIT-DEV-005
title: "Broad device cgroup rule"
---

# AMMIT-DEV-005 — Broad device cgroup rule

- **Name:** `broad_device_cgroup_rule`
- **Area:** `DEV`
- **Default severity:** `HIGH`

## What it checks

Checks for device cgroup rules that allow reading or writing every device of a type.

## Why it matters

A wildcard rule removes the device allow-list, so a process that can create a device node can reach host disks and memory.

## Remediation

Allow only the device major and minor numbers the workload needs.

**Docker:** `replace --device-cgroup-rule='c *:* rwm' with a specific rule`

## References

- [https://docs.docker.com/reference/cli/docker/container/run/#device-cgroup-rule](https://docs.docker.com/reference/cli/docker/container/run/#device-cgroup-rule)
- [https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#allowed-device-list](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#allowed-device-list)
