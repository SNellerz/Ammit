---
id: AMMIT-RES-001
title: "No PID limit"
---

# AMMIT-RES-001 — No PID limit

- **Name:** `no_pid_limit`
- **Area:** `RES`
- **Default severity:** `MEDIUM`

## What it checks

Checks whether the container can create an unbounded number of processes.

## Why it matters

Unlimited processes allow a compromised or faulty workload to exhaust host PID capacity.

## Remediation

Set a PID limit appropriate for the workload.

**Docker:** `add --pids-limit <n>`

## References

- [CIS Docker Benchmark 5.28](CIS Docker Benchmark 5.28)
