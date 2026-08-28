# Contributing

## Setup

```bash
git config core.hooksPath .githooks
```

That enables the `commit-msg` hook, which runs the same validator CI does — so a
commit that passes locally cannot be rejected upstream for a different reason.

The toolchain is pinned in `rust-toolchain.toml`; `rustup` will install it on
the first `cargo` invocation. `protoc` is also required, for `proto/dns.proto`.

## Branching — git flow

| Branch | Purpose | Branches from | Merges into |
|---|---|---|---|
| `main` | Released code. Every commit is a tagged release. | — | — |
| `develop` | Integration branch. The default target for PRs. | `main` | `release/*` |
| `feature/*` | One change. | `develop` | `develop` |
| `release/*` | Version bump, changelog, release fixes only. | `develop` | `main` **and** `develop` |
| `hotfix/*` | Urgent production fix. | `main` | `main` **and** `develop` |
| `support/*` | Backports to an older major. | the tag | — |

Name branches after what they do: `feature/svcb-ech-param`,
`fix/stale-endpoint-records`, `release/0.2.0`, `hotfix/0.1.1`.

Release and hotfix branches merge into **both** targets. Skipping the merge back
to `develop` is how a hotfix gets silently reverted by the next release.

```bash
# Feature
git switch develop && git pull
git switch -c feature/my-change
# ... commit ...
git push -u origin feature/my-change   # open a PR against develop

# Release
git switch -c release/0.2.0 develop
# bump [workspace.package] version, update CHANGELOG.md, update image tags
git switch main && git merge --no-ff release/0.2.0
git tag -a v0.2.0 -m "release 0.2.0"
git switch develop && git merge --no-ff release/0.2.0
```

## Commit messages — Conventional Commits 1.0.0

```text
<type>[optional scope][!]: <description>

[optional body]

[optional footer(s)]
```

Types: `build`, `chore`, `ci`, `docs`, `feat`, `fix`, `perf`, `refactor`,
`revert`, `style`, `test`.

Scopes match the module the change lives in: `alpn`, `derive`, `dns`, `fqdn`,
`metrics`, `state`, `watch`, `deploy`, `ci`.

Rules the hook enforces:

- the subject is 72 characters or fewer;
- the description starts lowercase and does not end with a period;
- a breaking change is marked with `!` after the type or scope, or a
  `BREAKING CHANGE:` footer.

```text
feat(dns): return NODATA with an SOA for unknown names
fix(watch): retract records when a Service is deleted
refactor(state)!: make apply() replace rather than merge a record set
```

Write the body to explain *why*, not what — the diff already says what.

## Versioning — SemVer 2.0.0

The version in `[workspace.package]` is the single source of truth; the
container tag and the Kustomize `newTag` follow it.

Given this is a controller rather than a library, the public interface that
SemVer governs is what an *operator* depends on:

- **MAJOR** — the annotation key or its syntax changes; a flag or environment
  variable is removed or its meaning changes; RBAC needs new permissions; the
  gRPC contract changes; generated record names or types change.
- **MINOR** — a new opt-in trigger, flag or metric; a new record kind; anything
  additive that leaves existing deployments working unchanged.
- **PATCH** — bug fixes, dependency bumps, documentation, internal refactors.

Pre-1.0, breaking changes bump the MINOR version, and each is called out under
`### Changed` in `CHANGELOG.md` with the migration step.

Changing a default TTL is a **MINOR** change: it alters observable DNS behaviour
but breaks nothing, and the value is configurable.

## Before opening a PR

```bash
cargo fmt --all
cargo clippy --all-targets --all-features -- -D warnings
cargo nextest run --all-features
cargo llvm-cov nextest --all-features --fail-under-lines 97
cargo deny check && cargo audit
```

## Code standards

- `#![forbid(unsafe_code)]`. This is not negotiable — there is no problem in
  this codebase that needs it.
- No `unwrap`, `expect`, `panic!` or slice indexing outside tests. A panic here
  takes DNS down for every workload in the cluster. Return a `ConfigError` for
  bad user input and an `Error` for a fatal condition.
- Keep logic in pure functions. `derive.rs` has no I/O at all, which is what
  makes the interesting behaviour testable without a cluster; new logic should
  go somewhere similar rather than inside the watch loop.
- Public items need rustdoc, and `cargo doc` runs with `-D warnings` in CI.
- Comments explain *why*. Anything surprising — a workaround, a lock-ordering
  requirement, a surprising trade-off — gets a comment saying what would break
  without it.
- New behaviour needs a test that would fail without it. Prefer a test that
  states the requirement (`deleting_a_service_retracts_its_records_immediately`)
  over one that states the mechanism.
