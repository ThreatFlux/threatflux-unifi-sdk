# Contributing to ThreatFlux UniFi SDK

Contributions are welcome. This guide covers local validation, documentation
accuracy, and the extra care required for controller-mutating tests.

## Getting started

1. Fork and clone the repository:
   `gh repo fork ThreatFlux/threatflux-unifi-sdk --clone`.
2. Create a branch: `git checkout -b feat/your-change`.
3. Make the change and update relevant tests and documentation.
4. Run `make ci`.
5. Open a pull request using a conventional-commit title.

## Development setup

The minimum supported Rust version is 1.96.0. The repository's
`rust-toolchain.toml` installs the pinned toolchain and required components.

```bash
make dev-setup
make build
make ci
```

Useful focused commands:

```bash
make fmt-check
make lint-strict
make test
make test-features
make test-doc
make docs-check
make docs
cargo package --locked --allow-dirty
```

### Development container

`.devcontainer` runs a self-hosted UniFi Network application next to the Rust
toolchain. It installs the application from Ubiquiti's legacy Debian repository
and MongoDB 7.0, on Debian Bookworm. That repository's package index has been
empty, and then the container build fails at this step. Ubiquiti's
[current self-hosting platform](https://ui.com/download/unifi), UniFi OS Server,
needs host services such as systemd and Podman, so it does not replace the
package in a container. Work on the host instead, and use an existing controller
for the credentialed tests below.

## Code guidelines

- Preserve the async API unless a change explicitly introduces a new surface.
- Return `UnifiError` through the crate's `Result<T>` alias in library code.
- Re-export public services and models from `src/lib.rs` when appropriate.
- Keep model serialization aligned with controller payloads.
- Avoid `unwrap()` in production paths.
- Run the strict Clippy flags from `Makefile` for API or implementation
  changes.

## Documentation contract

Public claims must be traceable to source or tests:

- Edit `examples/quickstart.rs` and copy it exactly between the README
  `BEGIN QUICKSTART` and `END QUICKSTART` markers.
- Update [API coverage](docs/api-coverage.md) when services, models, sync
  resources, or compatibility evidence changes.
- Update [configuration and security](docs/configuration.md) when TLS,
  authentication, environment variables, timeouts, or retry behavior changes.
- Update the [CLI guide](docs/cli.md) when clap arguments or commands change.
- Do not describe a Cargo feature as gating code unless a corresponding
  `cfg(feature)` exists and is validated.
- Qualify controller compatibility by the tested controller/version evidence;
  an implemented endpoint is not a universal support guarantee.
- Put security-sensitive defaults before the first copyable example, and show
  the secure override explicitly.
- Keep library configuration apart from CLI flags and environment variables.
- Install guidance uses `cargo add`, without a crates.io version number.

`make docs-check` validates MSRV/version claims, the exact Cargo feature table,
quickstart synchronization, install and TLS guidance, the security support
policy, required and obsolete README text, local links, and template
placeholders. The Documentation workflow also lints the Markdown, checks external
links, compiles the quickstart on the MSRV and stable Rust, runs the doctests,
and builds rustdoc with warnings denied.

## Tests

```bash
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps
```

### Credentialed controller tests

The `integration_tests` target is ignored by default and requires:

- `UNIFI_HOST`
- `UNIFI_USERNAME`
- `UNIFI_PASSWORD`
- optional `UNIFI_SITE` (default: `default`)
- optional `UNIFI_VERIFY_SSL` (default: `false`)
- optional `UNIFI_TIMEOUT_SECS` (default: `30`)

Run it explicitly:

```bash
cargo test --locked --test integration_tests \
  --features integration-tests -- --ignored --test-threads=1
```

Use `UNIFI_VERIFY_SSL=true` with a trusted certificate. These tests create and
delete a VLAN network and firewall address group; cleanup is best-effort. Use a
disposable/non-production site and a least-privilege test account.

## Commit and pull request guidelines

Use [Conventional Commits](https://www.conventionalcommits.org/):

- `feat`: new capability
- `fix`: bug fix
- `docs`: documentation-only change
- `refactor`: behavior-preserving code change
- `test`: test coverage
- `chore`: maintenance

Pull requests should explain the change, motivation, compatibility impact,
security impact, and validation performed.

## Release workflow

The Auto Release workflow opens a version-bump pull request from
`automation/release`. Review and merge it against the same `main` commit
used to generate the proposal. Once CI and Security pass on that merge,
Auto Release tags it, also if `main` has moved on by then. If one of them
fails, the run names the version and fails, or only warns if both also
started for a newer commit. Rerun the failed check if the failure was
temporary. Auto Release preserves an open proposal. Close an obsolete
proposal before requesting a replacement. If the version bump lands on a
different base or its checks can't pass, revert the stale bump through a
reviewed PR so Auto Release can propose a fresh version from the current
source. Release retries use the existing version tag. The tag workflow
also owns the release commit's container images. Scheduled and manually
dispatched branch runs still build and validate both architectures when
main is on a version bump. To republish the versioned images, dispatch
Docker on the release tag. Docker runs the same tagged-source check as
Release before it publishes a tag's images, so a tag that Release would
refuse publishes no image either. An image that was already published
stays in the registry; removing it is a separate registry step.

A maintainer listed in `REVIEWED_RELEASE_AUTHORS` in
`scripts/release_source.py` may also open the stable proposal from
`automation/release`, for example to finalize a version that merged but was
never tagged. Use the same title and a signed commit. Auto Release accepts it
only when someone other than its author who has write access to the
repository approved the exact head commit, and
the merge keeps that commit's base and tree.

The release check does not by itself tag a version that already merged untagged.
To recover from an untagged version, use one of these:

- Revert the stale bump through a reviewed PR, as described above, so Auto
  Release proposes a fresh version.
- Have a listed maintainer open a signed proposal from the current `main` that
  keeps the untagged version, titled for that version. Once another writer
  approves its exact head and it merges with the reviewed base and tree, Auto
  Release can tag that version.
- Have a listed maintainer open a proposal that bumps to the next version. The
  untagged version is then skipped, and its changes ship in the next one.

For a prerelease such as `0.7.13-rc1`, open a signed version proposal titled
`chore(release): v0.7.13-rc1` from the same repository's
`release/prerelease/v0.7.13-rc1` branch. Use a single signed commit on the
reviewed main base and obtain the normal independent approval and hosted
checks before merging. After checks pass on the merge commit, an existing
authorized release maintainer may tag that reviewed commit. The Release
workflow verifies the proposal, tag, and source, marks the GitHub release as
a prerelease, and skips crates.io publication.
After that prerelease is published, Auto Release can calculate a stable
version from checked main and open a signed stable proposal for the same
protected review. An explicit patch request can also start that proposal.

## Security issues

Do not open public issues for vulnerabilities. Follow
[SECURITY.md](SECURITY.md).
