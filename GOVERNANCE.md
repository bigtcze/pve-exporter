# Governance

## Project Maintainer

pve-exporter has a single maintainer, [`@bigtcze`](https://github.com/bigtcze), who owns the repository and is its only administrator. Commits on `main` come from the maintainer and from the Renovate bot (`renovate[bot]`).

## Roles

- **Maintainer:** owns the repository and its settings; reviews and merges changes; decides scope; cuts and publishes releases; handles security reports under [SECURITY.md](.github/SECURITY.md) and conduct reports under [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **Contributors:** anyone who files an issue, opens a pull request or reports a vulnerability privately, following [CONTRIBUTING.md](CONTRIBUTING.md).
- **Renovate:** automated dependency update pull requests, merged only through the same review and CI process as other changes.

## Decision Making

Decisions are made by the maintainer. Discussion happens in GitHub Issues and pull requests. Changes to published metrics, configuration keys, CLI flags, release asset names or installation and update behaviour are compatibility decisions and must be documented in the change and in the release notes.

The project's contracts are in [AGENTS.md](AGENTS.md) and [`.agents/`](.agents/).

## Review and Merge

Changes are expected to arrive through pull requests, with CI passing (`test`, `security` and `reproducible-build` jobs in [`required.yml`](.github/workflows/required.yml), gated by the aggregate `required` check).

**Current limitation:** the repository's default-branch ruleset blocks branch deletion and force-pushes and requires the `required` status check, but it does **not** yet require pull requests or reviews, and it does not require a branch to be up to date before merging. A commit can therefore still be pushed directly to `main` once it has passed the `required` check on another ref. Adding the pull-request requirement is a tracked owner action; see [docs/security/openssf-readiness.md](docs/security/openssf-readiness.md#owner-only-actions).

## Releases

The repository defines the technical quality gate for releases; it does not decide when a release happens, which version it uses, or whether it is approved. Those decisions are made outside the repository. A release is published by pushing an annotated stable `vX.Y.Z` tag on a `main` commit whose `required` CI check is green. The [release workflow](.github/workflows/release.yml) then refuses to publish unless the tag is a stable annotated tag on that commit, its message has real release notes, and a successful `required` run exists for that commit on `main`. It then builds, attests and publishes the GitHub release. Release artifacts are the binaries and `checksums.txt` listed in [docs/development/release.md](docs/development/release.md).

## Continuity

There is currently **no second maintainer** and **no documented access-recovery arrangement** for the repository or its release process. This is a known bus-factor risk and an owner action. It will be updated here when arrangements exist; none are implied by this document.

## Changes to This Document

The maintainer may update this document through a pull request.
