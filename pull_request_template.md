<!-- Keep each pull request to one topic. See CONTRIBUTING.md for the full guide. -->

## What changed and why

<!-- Say what was wrong or missing, and how this fixes it. -->

Closes #

## Type of change

- [ ] Bug fix or incorrect finding
- [ ] New or changed rule
- [ ] New source or output
- [ ] Documentation or website
- [ ] Build, CI, or dependencies

## How it was tested

<!-- List the commands you ran. Say if you used a real runtime or cluster, or only synthetic data. -->

## Effect on users

<!-- Can this change findings, verdicts, `--fail-on` results, or JSON output? Write "None" if not. -->

## Checklist

- [ ] `gofmt -w .`, `go generate ./...`, and `go vet ./...` leave nothing to fix or commit
- [ ] `go test -race ./...` and `go run ./cmd/ammit conformance --strict` pass
- [ ] No new Go dependencies, and ammit stays read-only
- [ ] Missing evidence gives `unknown`, not a pass
- [ ] No real secrets, hostnames, or private data in code, fixtures, or output
- [ ] `CHANGELOG.md` is updated if users will notice the change

**For a new or changed rule** (delete this part if it does not apply)

- [ ] Evidence is declared in `defaultInputs`
- [ ] A conformance case triggers it, and a safe setting does not
- [ ] NIST mapping added, and any CIS number checked against the benchmark
- [ ] Rule page added to `website/sidebars.js`
- [ ] `RULESET_VERSION` increased if results can change
