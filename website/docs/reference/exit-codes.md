---
id: exit-codes
title: Exit codes and errors
description: Stable Ammit exit codes and structured error identifiers for automation.
sidebar_label: Exit codes
---

# Exit codes and errors

Use the process exit code for control flow and JSON `error.code` for diagnosis.

| Exit | Meaning | Stable error |
|---:|---|---|
| `0` | Success | — |
| `1` | Internal error | — |
| `2` | Invalid flags or input | `AMMIT_E_INVALID_FLAGS` |
| `3` | Unknown command | `AMMIT_E_UNKNOWN_COMMAND` |
| `4` | Target required | `AMMIT_E_TARGET_REQUIRED` |
| `5` | Target not found | `AMMIT_E_TARGET_NOT_FOUND` |
| `6` | Target ambiguous | `AMMIT_E_TARGET_AMBIGUOUS` |
| `10` | Invalid Docker host | `AMMIT_E_DOCKER_HOST` |
| `11` | Cannot connect to Docker | `AMMIT_E_DOCKER_CONNECT` |
| `12` | Docker API error | `AMMIT_E_DOCKER_API` |
| `20` | Policy threshold met | `AMMIT_E_POLICY_FAILED` |
| `130` | Interrupted | — |

Exit `20` is not a scan failure. The scan completed, but at least one active
finding met `--fail-on`. In JSON output, `ok` remains `true` while the policy
section records the threshold and result.

## Structured errors

```json
{
  "ok": false,
  "error": {
    "code": "AMMIT_E_TARGET_NOT_FOUND",
    "message": "no container matching \"api\""
  }
}
```

Match `error.code`, not the human-readable `message`.
