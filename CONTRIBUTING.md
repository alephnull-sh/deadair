# Contributing

Open an issue to report a bug, share an unexpected scan result, or suggest a change. For bugs
and scan results, include the deadair version, backend version, command, exit code, expected and
actual results, and a small reproduction. Remove credentials and customer data before posting.

Pull requests are for maintainers. Use an issue to discuss the problem or proposed approach.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Local validation

Use the Go version in `go.mod`. Run the local checks from the repository root.

```sh
make validate
```

Pull-request CI runs `make validate` for formatting, vet, unit tests, documentation links, the race
detector, a static build, and a `go mod tidy` comparison. It needs no SIEM credentials or Docker.
The tidy check uses temporary module files for the comparison.

If terminal output changes, run `make verify-examples` on Unix with Python 3.8 or later.
CI compares the saved terminal recordings with the build. [Regenerate the examples](docs/examples/README.md#record-the-examples)
and review the screenshots before committing a change to the recordings.

CI also checks the GitHub Action wrapper and curated release notes. Run `make vuln` locally
after dependency or toolchain changes.

Keep tests close to the behavior they cover. Table-driven tests work well for parsers and
normalization. Run the relevant package while working, then run `make validate` before opening the
pull request. CI also builds every macOS, Linux, and Windows release target and runs tests on
Windows.

## Optional live integration tests

Docker integration tests use throwaway Elastic and OpenSearch stacks. Run each backend separately or test both together.

```sh
make elastic-integration
make opensearch-integration
make fleet-integration
```

`make integration` runs all three. See [integration/README.md](integration/README.md) for tested
versions, overrides, setup and cleanup commands, and fixture behavior. Name new tests
`TestElastic*`, `TestOpenSearch*`, or `TestFleet*` so trusted integration CI picks them up.
Pull-request CI never starts these services or receives repository secrets.

Sentinel tests use the `TestSentinel*` prefix and run separately against a disposable Azure lab.
The integration guide covers their setup, permissions and cleanup. Run these tests separately
from `make integration`.

## The read-only invariant

deadair's production backend interface is read-only. A production credential may list or inspect
rules, sources, mappings, and aggregate statistics. It must not create, update, or delete anything
in the monitored SIEM. Do not add a write method or broaden a documented role to make an
implementation easier.

Integration setup may use an administrator credential only to create and remove synthetic fixtures
inside a throwaway stack. Each backend proof must scan with the documented least-privilege
credential and show that representative writes with that credential are rejected.

## Fixtures, reports, and redaction

Use synthetic fixture names and generated events. Never commit real credentials, customer exports,
tenant names, rule names, index patterns, report files, or state files. Test redaction whenever a
new report field can contain operator-controlled or tenant-identifying text. Share the smallest
synthetic reproduction or excerpt from `--redact` output. Review the excerpt and command for
sensitive details before posting.

Report format changes need compatibility tests and documentation. Report unsupported or
unavailable backend inputs explicitly so missing evidence stays visible.

## Backend changes

Use the [backend RFC template](.github/ISSUE_TEMPLATE/backend_rfc.md) for a new backend, a new
backend major, or a material API or permission change. Include exact versions, API methods,
least-privilege credentials, capability gaps, rejected-write proof, fixtures, and report
compatibility.

Keep the workflow matrix, compose defaults, integration guide, and credential guides aligned when
changing tested versions.
