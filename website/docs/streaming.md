---
id: streaming
title: Streaming Mode
description: Continuously watch live Docker resource metrics with Ammit stats.
---

# Streaming Mode

Use `--watch` with `stats` to continuously refresh live metrics.

```sh
ammit stats my-target --watch
ammit stats my-target --watch --watch-interval 1s
```

## Rules

- `--watch` works only with `stats`.
- `--watch` cannot be combined with `--json`.
- `--watch-interval` must be greater than zero.
- Press Ctrl+C to stop. A clean watch exit uses status `0`.
