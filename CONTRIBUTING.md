# Contributing to ammit

Thank you for helping. Bug reports, incorrect findings, new rules, and
documentation fixes are all welcome.

## Report a problem

- **Security vulnerability:** report it privately. See [SECURITY.md](SECURITY.md).
  This includes any secret that ammit prints without masking.
- **Bug, incorrect finding, or idea:**
  [open an issue](https://github.com/SNellerz/Ammit/issues/new/choose).

Issues are public. Remove secrets, hostnames, IP addresses, and private image
names first.

For a new rule, a new source, or a large change, open an issue before you write
code so that we can agree on the approach.

## Set up

You need the Go version in [go.mod](go.mod). You need Node.js 24 only for the
documentation site. The tests do not need Docker or a cluster.

```bash
git clone https://github.com/SNellerz/Ammit.git
cd Ammit
go build ./...
go test ./...
```

## Principles

Every change must keep these true:

- **Standard library only.** Do not add Go module dependencies.
- **Read-only.** ammit never changes a container, host, or cluster, and never
  runs commands inside a container.
- **Missing evidence is `unknown`.** Never report a pass for something that was
  not checked.
- **No secrets in output.** Report the name of a setting, not its secret value.
- **Stable interfaces.** Do not rename or reuse a rule ID. JSON output only gains
  fields until version 1.0.

## Before you open a pull request

Run the checks that CI runs:

```bash
gofmt -w .
go generate ./...
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test -race ./...
go run ./cmd/ammit conformance --strict
```

If you changed the documentation site or added a rule, also build the site:

```bash
cd website
npm ci
npm run build
```

`go generate` writes these files. Commit the result, but do not edit them by hand:

- `schemas/v1` and `website/static/schemas`
- `website/docs/checks`
- `website/docs/schemas.md`
- `website/docs/standards.md`

If you meant to change report output, update the golden files and review the diff:

```bash
go test ./internal/scan ./internal/output -update
```

## Add or change a rule

1. **Register the rule** in the `internal/scan/rules_*.go` file that fits. Use the
   next free `AMMIT-<AREA>-<NNN>` ID. Set `Sources` if the rule applies to only
   some sources.
2. **Declare its evidence** in `defaultInputs` in `internal/scan/rules.go`. This
   is what makes a rule report `unknown` when evidence is missing.
3. **Collect the evidence** in `internal/source` if no collector provides it. Mark
   the field as unsupported in sources that cannot see it.
4. **Map it** to NIST in `internal/standards/nist.go`. Add a CIS mapping in
   `internal/standards/cis.go` only if you checked the number in that version of
   the benchmark. A mapping shows a related control, not compliance.
5. **Add the rule page** to `website/sidebars.js`.
6. **Add tests** and conformance cases, as described below.
7. **Update** `CHANGELOG.md`, and increase `RULESET_VERSION` in
   `internal/scan/rules.go` if results can change.

A good rule describes a real risk, cites primary documentation, suggests a fix,
and does not fail on common safe settings.

## Add a conformance case

Cases are in `test/conformance/corpus.json`, with raw input under
`test/conformance/fixtures`. Every rule needs at least one case that triggers it.
Where you can, also add a safe case and one where the evidence is missing.

- Prefer raw fixtures to inline snapshots, so that the collector is tested too.
- Use made-up values only. Use `.invalid` hostnames and the documentation address
  ranges, such as `192.0.2.0/24`.
- Check rule IDs, statuses, coverage, and attack path counts, not titles or
  detail text.
- If the input holds a fake secret, add it to `output_excludes` to prove that it
  is masked.

## Pull requests

- Work on a branch and open the pull request against `main`.
- Keep each pull request to one topic, and link the issue it resolves.
- Explain what changed, why, and how you tested it. Say if you tested against a
  real runtime or cluster.
- You may use AI tools, but you must understand and test what you submit.
- All CI checks must pass before merging.

## License

ammit uses the [Apache License 2.0](LICENSE). Unless you state otherwise,
contributions you submit are provided under the same license.
