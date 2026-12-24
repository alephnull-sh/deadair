<!-- Please open an issue for bug reports or suggestions. Maintainers handle
implementation PRs; see CONTRIBUTING.md. -->

## What changed

Describe the operator problem and what this pull request changes.

## How it was checked

- [ ] `make validate`
- [ ] Tests cover the changed behavior, including any changes to CLI output or exit codes
- [ ] Relevant integration tests were run, or the reason they were not is noted below

## Safety and compatibility

- [ ] Production backend code makes only read-only calls to the monitored SIEM
- [ ] Fixtures and examples contain no credentials, customer data, or unredacted SOC names
- [ ] User-facing behavior and report contract changes are documented
- [ ] Backend API changes link to an accepted backend RFC, or this does not apply

Notes for reviewers
