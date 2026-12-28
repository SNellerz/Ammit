---
id: AMMIT-PRIV-002
title: "Privileged lifecycle hook"
---

# AMMIT-PRIV-002 — Privileged lifecycle hook

- **Name:** `privileged_lifecycle_hook`
- **Area:** `PRIV`
- **Default severity:** `HIGH`
- **Sources:** `compose`

## What it checks

Checks Compose pre_start, post_start, and pre_stop hooks for privileged access.

## Why it matters

A privileged hook has full host capabilities even when the service itself is unprivileged.

## Remediation

Remove privileged from the hook, or do the work at image build time.

## References

- [https://github.com/compose-spec/compose-spec/blob/main/spec.md#post_start](https://github.com/compose-spec/compose-spec/blob/main/spec.md#post_start)
