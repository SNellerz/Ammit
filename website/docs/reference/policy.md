---
id: policy
title: Policy files
description: Configure fail thresholds, suppressions, expiry, target matching, and severity overrides.
sidebar_label: Policy
---

# Policy files

Policy applies to `audit`, `attack-paths`, `plan-remediation`,
`verify-remediation`, `scan`, `scan --all`, `all`, and `host`. Ammit loads the
first policy found:

1. `--policy <path>`
2. `./.ammit.json`
3. `$XDG_CONFIG_HOME/ammit/policy.json`
4. `$HOME/.config/ammit/policy.json`

A command-line `--fail-on` overrides the file's `fail_on` value.

## Example

```json
{
  "version": 1,
  "fail_on": "HIGH",
  "ignore": [
    {
      "id": "AMMIT-MOUNT-001",
      "reason": "CI runner intentionally controls Docker",
      "expires": "2027-01-01",
      "targets": ["ci-*"]
    }
  ],
  "severity_overrides": {
    "AMMIT-NET-001": "INFO"
  }
}
```

## Suppressions

Every suppression requires a stable rule `id`, or rule `name`, and a human
`reason`. Add `targets` globs and an ISO date in `YYYY-MM-DD` format to keep the
exception narrow and reviewable.

Suppressed results remain in reports with `"status": "suppressed"` and a
`suppression` object. They do not trigger `fail-on` and are not active SARIF
results. An expired suppression reactivates the finding and adds
`AMMIT-POLICY-001`.

## Severity overrides

Use `severity_overrides` only when deployment context changes the effective
impact. The report exposes the evaluated severity separately from the stable
rule's default severity.
