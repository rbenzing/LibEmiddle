# LibEmiddle Versioning

LibEmiddle follows [Semantic Versioning](https://semver.org/). This document says how a
version is chosen, where it is written down, and what CI checks. The checks are implemented
in [`.github/scripts/check-version.sh`](.github/scripts/check-version.sh).

## The rule

**A pull request that changes shipped code raises the version, in the same pull request.**

"Shipped code" is anything that ends up in a published package: `LibEmiddle/`,
`LibEmiddle.Domain/`, `LibEmiddle.Abstractions/`, `runtimes/`, `Directory.Build.props`,
`Directory.Build.targets` and `Directory.Packages.props`. A pull request that only touches
tests, documentation or CI needs no new version.

So the version on `main` always names the code on `main`, and the changelog entry is written
by the person who made the change, while they still remember what it does.

## Choosing the version

**MAJOR.MINOR.PATCH**, raised by exactly one step from the version on `main`:

| Raise | When | Example |
|---|---|---|
| **MAJOR** | A change that breaks callers or peers: a public type or member removed, renamed or changed in meaning; or a wire-format change that stops old and new versions exchanging messages. | 2.8.0 → 3.0.0 |
| **MINOR** | New functionality that existing callers and peers are unaffected by. | 3.0.0 → 3.1.0 |
| **PATCH** | A fix that changes no public API and no wire format. | 3.0.0 → 3.0.1 |

A security fix follows the same table. If fixing a vulnerability breaks the wire format, it
is a major release; say so prominently in the changelog rather than hiding it in a minor.

## Where the version is written

| What | Where | Notes |
|---|---|---|
| Package version | `<VersionPrefix>` in [`Directory.Build.props`](Directory.Build.props) | The only place it is set. No project file sets a version. |
| Version shown to users | The version badge and the install command in [`README.md`](README.md) | Must state the same version. The README is packed into the package. |
| Release notes | A `## [x.y.z] - YYYY-MM-DD` section in [`CHANGELOG.md`](CHANGELOG.md) | Must be the newest section. Do not leave entries under `[Unreleased]`. |
| Protocol version | [`ProtocolVersion.cs`](LibEmiddle.Domain/Constants/ProtocolVersion.cs) | See below. |

In the changelog, put anything that breaks callers or peers under a `### Breaking` or
`### Removed` heading. CI treats either heading as a statement that the release is major.

## Protocol version

The wire protocol has its own version, `MAJOR_VERSION.MINOR_VERSION` in `ProtocolVersion.cs`.
It is sent in key bundles, key exchange messages and device messages, and a peer on another
protocol major version is refused.

- Raise the protocol **major** version when old and new peers can no longer exchange
  messages, and set `MIN_SUPPORTED_MAJOR_VERSION` to the oldest protocol the new code can
  still talk to. This requires a package **major** release.
- Raise the protocol **minor** version for an addition old peers can ignore. This requires
  at least a package **minor** release.
- The two numbers are otherwise independent: most package releases leave the protocol
  version alone.

| Package | Protocol | |
|---|---|---|
| 3.x | 3.0 | Authenticated message headers; session ID derived from the handshake. |
| 2.x | 2.0 | Not interoperable with 3.x. |

## What CI checks

On every pull request to `main`, the `version-check` job fails unless:

1. If shipped code changed, `<VersionPrefix>` is higher than on `main`.
2. The new version is the next patch, minor or major version. Skipping one is an error.
3. That version has not already been tagged.
4. `CHANGELOG.md` has a section for the new version, it is the newest section, and nothing
   is left under `[Unreleased]`.
5. If that section has a `### Breaking` or `### Removed` heading, the release is major.
6. If the protocol major version changed, the release is major; if the protocol version
   changed at all, the release is not a patch.
7. No `.csproj` file sets a version of its own.
8. `README.md` states `<VersionPrefix>` in its version badge and its install command. This
   one is checked on every pull request, including those that change no shipped code.

To run the same check before pushing:

```bash
bash .github/scripts/check-version.sh pr origin/main
```

CI cannot tell whether a change *is* breaking; it can only hold you to what the changelog
says. Rule 5 works because reviewers read the changelog entry.

## Releasing

A release publishes the version that is already on `main`. Nothing is edited at release time.

1. Merge the pull request. `main` now carries the new version and its changelog entry.
2. Run the **Release** workflow (`release.yml`) from `main`. It checks that the version has
   a changelog entry and has not been released, builds and tests, packs, attests the
   packages, tags the commit `vX.Y.Z` and creates the GitHub release with the changelog
   entry as its notes.

Pushing a `vX.Y.Z` tag by hand does the same through `dotnet.yml`. The tag must name the
`<VersionPrefix>` of the tagged commit, or the workflow fails.

## Branches

`main` is the only long-lived branch. Work happens on short-lived branches that are merged
by pull request and deleted.

An older major version that needs a fix is branched from its last tag when the need arises
(for example `git switch -c release/2.8 v2.8.0`), fixed, tagged from that branch and the
branch deleted. Earlier versions of this document described permanent `legacy-1.0` and
`experimental` branches; they are no longer used.

## Supported versions

| Version | Status |
|---|---|
| 3.x | Current. |
| 2.x | Superseded. Not interoperable with 3.x; upgrade. |
| 1.x | Unsupported. |
