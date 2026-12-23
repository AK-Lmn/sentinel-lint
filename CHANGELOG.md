# Changelog

All notable changes to sentinel-lint are documented in this file. The format is based on Keep a Changelog, and this project uses Semantic Versioning.

## [Unreleased]

## [0.5.1] - 2026-12-23

A security release. Update if you use sentinel-lint to block pull requests.

### Security

- `actions/script-injection` and the other Actions rules missed the same value in another spelling: `github.event.comment['body']`, names in another case, `toJSON(github.event)`, `env.NAME` with an untrusted value, flow and JSON steps, escaped keys, aliases, plain text over several lines, and an expression after the text `'}}'`. Workflows and expressions now go through one reader that follows the YAML and expression rules.
- `container/curl-pipe-shell`, `container/privileged-mode`, `container/docker-socket-mount` and `container/host-network` missed exec form, here-documents, `bash <(curl ...)`, shells named by path, `privileged: yes`, flow and aliased settings, `/run/docker.sock` and defaults such as `${SOCK:-/var/run/docker.sock}`.
- `agent/shell-override-instruction` and `agent/exfiltration-instruction` missed a command after an apostrophe, after "do not hesitate to", after an earlier forbidden command on the line, and uploads written as `-d@.env` or `--json`.
- `mcp/plaintext-secret` and `repo/hardcoded-token` missed a repeated `env` key, a password in a URL, a value after `--api-key`, tokens elsewhere in an MCP manifest, and tokens on a long line that also holds the word `example`.
- A repository with more than 20,000 files could pass with its workflows unread. Workflows, Dockerfiles, agent and MCP files are now read first.
- Composite actions in folders such as `.github/actions/build` were skipped.
- Scanning `.github`, `.github/workflows` or one workflow file by path ran no Actions rules.
- Files in UTF-16 or with one NUL byte, and a `CLAUDE.md` that is a link to another file in the repository, were skipped without a word.
- The GitHub Action scanned nothing and passed when its own folder was reached through a symbolic link, as on some self-hosted runners.
- Crafted files could keep the scanner busy for minutes.
- A file name, a configuration key or an MCP server name could write a workflow command into a CI log, or a link into the step summary.

### Changed

- **New exit code 4.** A scan that could not check everything no longer passes. The Action fails the step, prints the reasons and sets the new output `scan-complete`. See [incomplete scans](docs/configuration.md#incomplete-scans).
- JSON reports have `summary.complete` and `incomplete`. SARIF reports set `executionSuccessful` to `false` for an incomplete scan. `scan()` returns `complete` and `incomplete`.
- A repeated JSON key resolves to the last entry, as in `JSON.parse`.
- A path below `.github` is reported relative to the repository, for example `.github/workflows/ci.yml`.

### Added

- Added `actions/github-script-injection`, which reports untrusted expressions in the script of `actions/github-script`. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#42](https://github.com/draarivpatel-ui/sentinel-lint/pull/42).
- Added `supply-chain/npmrc-strict-ssl-off`, which reports an `.npmrc` that turns TLS verification off or uses a registry without HTTPS. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#43](https://github.com/draarivpatel-ui/sentinel-lint/pull/43).
- Added `k8s/privileged-container`, which reports privileged containers in Kubernetes manifests and Helm charts. Contributed by [@thecodeworm](https://github.com/thecodeworm) in [#44](https://github.com/draarivpatel-ui/sentinel-lint/pull/44).
- Thank you @thecodeworm for all three. The pack now has 38 rules.
- `getMembers` returns every entry of a repeated JSON key.

### Upgrade impact

- Expect new findings where an unsafe setting was written in one of the forms above, and from the three new rules.
- A repository with more than `maxFiles` files, or with a workflow, Dockerfile, agent or MCP file above `maxFileSize`, now exits with 4 until you raise the limit or exclude the path. `--fail-on off` and `fail-on: none` still never fail after a scan.
- An unsafe expression in a YAML comment is no longer reported, because GitHub never runs it.

## [0.5.0] - 2026-12-20

### Added

- Added `repo/committed-dotenv`, which reports dotenv files that hold real looking values. Contributed by [@stackdev-ash](https://github.com/stackdev-ash) in [#17](https://github.com/draarivpatel-ui/sentinel-lint/pull/17).
- Added a code of conduct, plus issue forms for bugs and false positives.

### Changed

- Documented that a configuration file in the scanned project can load plugins, and how to scan a project you do not trust.
- Rewrote the README around a quick start, with a logo and a real scan. Configuration and plugin reference moved to `docs/configuration.md` and `docs/plugins.md`.
- Updated the GitHub Marketplace description.

### Upgrade impact

- `repo/committed-dotenv` can report new warnings in repositories that were clean under 0.4.0. A warning fails the command line default threshold, but not the `high` default of the GitHub Action. No other rule changed.

## [0.4.0] - 2026-12-05

### Added

- Expanded the built-in pack from 15 to 31 rules across GitHub Actions, MCP configuration, AI-agent instructions, Dockerfiles, Compose files and repository source hygiene.
- Added agent instruction detection for hidden Unicode, remote shell execution instructions, security-review suppression and credential exfiltration instructions.
- Added Dockerfile and Compose checks for root execution, remote installation patterns, privileged mode, host networking and Docker socket mounts.
- Added deeper GitHub Actions checks for missing permissions, environment file injection, flow forms, CRLF input, composite action metadata and action lockfile evidence.
- Added `chain/ci-to-agent-escalation`, a repository-level correlation rule that links privileged or unpinned GitHub Actions evidence with high-confidence AI-agent instruction or MCP configuration risk evidence in the same repository.
- Added `mcp/cross-server-toxic-flow`, an offline same-manifest MCP graph rule that detects untrusted external content servers combined with unmitigated filesystem, shell or git servers.
- Added `actions/expression-dataflow`, a lightweight intra-step taint rule for untrusted GitHub event expressions assigned to step env variables and expanded unsafely in shell run blocks.
- Added SARIF `relatedLocations` for correlation and dataflow evidence. Evidence is deterministic and capped per result and per scan. MCP findings state source and sink inference confidence, chain findings reserve evidence space for both surfaces, and capped results state how many entries were omitted.
- Added deterministic fuzz coverage and security metadata checks for CWE and OWASP rule annotations.

### Changed

- Hardened CI, CodeQL, Scorecard and contributor documentation for OpenSSF hygiene.
- Reduced real-world false positives in action pinning, container non-root inference and Compose socket detection.
- JSON and public TypeScript findings preserve normalized related evidence.
- Rule documentation now states the bounded scope of intra-step dataflow and offline MCP capability inference.

### Fixed

- Closed lockfile parsing, container image trust, scanner trust verification, policy provenance and Compose socket detection bypasses identified during review.
- Replaced suppression rule-id parsing with a linear-time scanner after CodeQL reported polynomial-redos alerts.

### Security

- The inline suppression parser no longer uses a polynomial-time regular expression shape for rule ids. No CVE or public advisory was assigned.

### Upgrade impact

- No runtime dependency was added. Schema validation and fuzz helpers remain development-only dependencies. The scanner remains offline and deterministic.
- Node.js 18.18 or newer is still required.
- New agent, container, workflow, MCP and correlation rules can produce findings in repositories that were clean under 0.2.0. Use the documented rule configuration only after reviewing the new findings.
- Repositories with both workflow risk evidence and agent or MCP risk evidence may see new critical correlation findings. Review `chain/ci-to-agent-escalation` first, then disable or tune individual rules only with a documented reason.
- Repositories using external fetch or browser MCP servers beside privileged filesystem, shell or git servers may see new findings. Prefer read-only or sandboxed server configuration.
- Safer double-quoted env references remain accepted, but unsafe unquoted, command-position, eval, source and shell `-c` uses can now fail scans at error severity.

[Unreleased]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.1...HEAD
[0.5.1]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/draarivpatel-ui/sentinel-lint/compare/v0.2.0...v0.4.0
