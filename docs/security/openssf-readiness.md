# OpenSSF Readiness Assessment

> **Update (after #94, not reassessed here):** `CONTRIBUTING.md` now requires a `Signed-off-by` line on every commit (DCO 1.1). Items 8 and the `dco` row below record the state at `540dcba`.
>
> **Update (2026-12-29, issue [#103](https://github.com/bigtcze/pve-exporter/issues/103); not reassessed here):** The project is registered at bestpractices.dev ([project 19032](https://www.bestpractices.dev/projects/19032)). README.md on `main` (commit `3512e12`, PR [#104](https://github.com/bigtcze/pve-exporter/pull/104)) shows the Best Practices badge. The public entry, read 2026-12-29 at about 22:02 UTC, has `badge_level` `passing` (`achieved_passing_at` 2026-12-29T21:29:52Z), `achieve_passing_status` `Met` and `achieve_silver_status` `Unmet`. That entry is the maintainer's self-certification, not an independent audit, and its answers are not this page's assessment. For example, the entry has `report_responses` Met (this page: Partial), `know_secure_design` Met (this page: Owner), `vulnerability_report_response` N/A (this page: Partial) and `release_notes_vulns` N/A (this page: Partial). The entry also differs from this page on other rows, or leaves them unanswered. None of those rows were reassessed here. The statements about registration, the badge and the passing level are superseded where marked below. Statuses, counts and open items otherwise stay as the 2026-12-26 snapshot.
>
> Issue [#11](https://github.com/bigtcze/pve-exporter/issues/11). Assessed on the default branch `main` at commit `540dcba` on 2026-12-26 (UTC). GitHub settings, the Scorecard result, the criteria and the release assets were read on that date and are dated where they appear. These statuses are a snapshot for that date. They are not an OpenSSF certification, badge award or independent audit.

## Criteria sources and versions

| Source | Version or date | Used for |
|--------|-----------------|----------|
| OpenSSF Best Practices criteria, [`criteria/criteria.yml` at 880f1cb](https://github.com/coreinfrastructure/best-practices-badge/blob/880f1cb943a815f4418980391360d47e707321fa/criteria/criteria.yml) (blob `7804ec1`) | upstream commit `880f1cb`, read 2026-12-26 | Passing (67 IDs) and Silver (55 IDs) lists |
| OpenSSF Best Practices official criterion text, [`config/locales/en.yml` at 5ea0f48](https://github.com/coreinfrastructure/best-practices-badge/blob/5ea0f484ea2e4d56a8149c490b4d109d18e85f28/config/locales/en.yml) (blob `c0ed63d`) | upstream commit `5ea0f48`, read 2026-12-26 | Official wording quoted for the criteria marked "(official en.yml text)" and for the regression and release criteria |
| OpenSSF Baseline (OSPS), [ossf/security-baseline tag `v2026.08.28`](https://github.com/ossf/security-baseline/releases/tag/v2026.08.28) | tag `v2026.08.28` (commit `a26a796`), read 2026-12-26 | 25 entries with maturity-1 applicability; `OSPS-BR-01.02` is `Retired` upstream and is listed as N/A |
| Scorecard, [public API](https://api.scorecard.dev/projects/github.com/bigtcze/pve-exporter) | queried 2026-12-26: Scorecard v5.7.0, scan 2026-12-26T08:37:44Z, commit `540dcba`, score 7.5 | Automated Scorecard checks. Dated snapshot: the `scorecard.yml` workflow runs weekly and on pushes to `main`, so the score changes |

Level notes: the level for each ID is taken from the Passing or Silver list it belongs to. The criteria file reuses some IDs in both lists with different levels, so such an ID is assessed once per list. The ID is the key; the criterion text is not restated.

Scope: the Best Practices badge is awarded only after the project is registered at [bestpractices.dev](https://www.bestpractices.dev/). ~~The project is **not registered**.~~ *Superseded 2026-12-29 (see the top update):* the project is registered and the badge is in README.md. ~~A `projects.json` lookup for the repository URL returned an empty list on 2026-12-26, so no Best Practices level is claimed.~~ In the 2026-12-26 snapshot, that lookup returned an empty list and no level was claimed.

## Status legend

- **Met**: the repository or a setting supports the criterion, and the evidence is cited.
- **Partial**: the criterion is partly met, or the evidence is weaker than the criterion asks for. The gap is stated.
- **Unmet**: the criterion is not met today.
- **Owner**: the criterion depends on a maintainer attestation, a GitHub setting, or a decision the repository cannot verify.
- **N/A**: the criterion does not apply to this project. The rationale is given.

## Summary

- Passing (67 IDs): Met 51, Partial 8, Unmet 1, Owner 2, N/A 5.
- Silver (55 IDs): Met 37, Partial 4, Unmet 6, Owner 1, N/A 7.
- OSPS Baseline Level 1 (25 IDs): Met 18, Partial 3, Unmet 0, Owner 2, N/A 2.

Every ID from both criteria lists appears in its table, so a criterion missing from a table is a bug in this document.

Key open items: TLS certificate verification is off by default (Silver `crypto_certificate_verification` and `crypto_verification_private` are Unmet). *Superseded 2026-12-29 (see the top update):* the project is registered, the public entry is at the passing level, and README.md shows the badge. Silver (`achieve_silver_status`) is Unmet in that entry. No second maintainer or access-recovery arrangement exists (`access_continuity`, `bus_factor`). Secret scanning and push protection are disabled (OSPS-BR-07.01). The default-branch ruleset requires a pull request but no approving review. `signed_releases` is Partial because tags are not GPG-signed and the attestations are keyless.

## Must not be claimed

- **Not** a silver or gold Best Practices level. `achieve_silver_status` is Unmet in the public entry (checked 2026-12-29). *Changed 2026-12-29 (see the top update):* the project is registered and the passing level may be cited as the maintainer's self-certified entry (project 19032), dated. It is not an OpenSSF audit or certification, and this page has not verified it independently.
- **Not** OpenSSF Baseline compliance, or a claim that every Level-1 requirement is met.
- **Not** a Scorecard score other than the 2026-12-26 snapshot: 7.5 at commit `540dcba`, Scorecard v5.7.0.
- **Not** verified MFA for the maintainer account. The API does not expose it.
- **Not** attested releases for v1.14.4 or earlier. `gh attestation verify` on the v1.14.4 amd64 binary failed with HTTP 404 on 2026-12-26. Tags are annotated, not GPG-signed.
- **Not** a required approving review before merging to `main`. The ruleset requires a pull request, but the approving review count is 0.
- **Not** TLS certificate verification by default. The exporter's default `insecure_skip_verify: true` means the Proxmox API connection and its credentials are not verified.
- **Not** publisher authentication from `checksums.txt` alone. Checksums and binaries come from the same HTTPS release. Provenance attestations are checked with `gh attestation verify`.
- **Not** a published SBOM or third-party license notice file in release assets (see [Known gaps](#known-gaps)).
- **Not** a secure-design or secure-knowledge attestation from the maintainer.

## Owner-only actions

1. ~~**Register at bestpractices.dev** and complete the self-assessment, using this document as the source. Add the Best Practices badge only after registration.~~ *Done 2026-12-29 (see the top update):* registration is complete and the badge is in README.md. Reconciling the entry's answers with this page has not been done.
2. **Attest MFA** for the `bigtcze` account (OSPS-AC-01.01). The GitHub API does not expose 2FA status.
3. **Enable secret scanning and push protection** under repository security settings (OSPS-BR-07.01; Passing `no_leaked_credentials`). Checked 2026-12-26: both are disabled.
4. **Enable Dependabot alerts**, not Dependabot version or security-update PRs. Renovate remains the update bot. Checked 2026-12-26: the `vulnerability-alerts` endpoint returns HTTP 404.
5. **Optionally enable `sha_pinning_required`** in Actions settings. Checked 2026-12-26: the setting is false, and every `uses:` in `.github/workflows/` is pinned to a full commit SHA.
6. **Name a second maintainer or document access-recovery arrangements** (Silver `access_continuity`, `bus_factor`).
7. **Make the secure-design and common-error attestations** (Passing `know_secure_design`, `know_common_errors`).
8. **Decide on DCO sign-off** (Silver `dco`).
9. **Decide whether keyless Sigstore attestations meet Silver `signed_releases`.** If they do not, publish a signing key and document how to verify it.
10. **Decide on history cleanup** for the committed binaries in `7200809` and `c595933` (OSPS-QA-05.01, OSPS-QA-05.02). Rewriting history affects every clone.
11. **Decide the CGO default and debug-symbol policy** for release builds (Silver `build_preserve_debug`).
12. **Confirm the default role for new collaborators** (OSPS-AC-02.01). Checked 2026-12-26: `bigtcze` is the only collaborator, with admin rights. The default role offered to an invitee was not checked.
13. **Decide the TLS verification default** for the Proxmox API client (`insecure_skip_verify`, currently `true`). Silver `crypto_certificate_verification` and `crypto_verification_private` stay Unmet until it changes. A change of default is a compatibility decision, and the product contract forbids changing it silently.
14. **Decide whether release notes state fixed project vulnerabilities** (Passing `release_notes_vulns`; see its row).

## Unresolved mandatory requirements

MUST-level requirements whose status is Unmet, Partial or Owner. N/A rows are excluded. Each row needs an owner action or a follow-up change.

| List | ID | Status |
|---|---|---|
| Passing | `release_notes_vulns` | Partial |
| Passing | `report_responses` | Partial |
| Passing | `vulnerability_report_response` | Partial |
| Passing | `vulnerabilities_fixed_60_days` | Partial |
| Passing | `know_secure_design` | Owner |
| Passing | `know_common_errors` | Owner |
| Silver | `achieve_passing` | Unmet (2026-12-26; the entry shows Met on 2026-12-29, see the top update) |
| Silver | `access_continuity` | Unmet |
| Silver | `documentation_achievements` | Partial |
| Silver | `warnings_strict` | Partial |
| Silver | `crypto_certificate_verification` | Unmet |
| Silver | `crypto_verification_private` | Unmet |
| Silver | `signed_releases` | Partial |
| OSPS L1 | `OSPS-AC-01.01` | Owner |
| OSPS L1 | `OSPS-AC-02.01` | Owner |
| OSPS L1 | `OSPS-BR-07.01` | Partial |
| OSPS L1 | `OSPS-QA-05.01` | Partial |
| OSPS L1 | `OSPS-QA-05.02` | Partial |

Count: 18 MUST-level items are not Met (6 Passing, 7 Silver, 5 OSPS L1).

## Known gaps

- TLS verification to the Proxmox API is off by default (`insecure_skip_verify: true`).
- Secret scanning and push protection are disabled.
- The default-branch ruleset does not require an approving review.
- Tags are not GPG-signed. Attestations are keyless Sigstore attestations for v1.15.0 and later.
- The scheduled fuzz workflow has no recorded runs as of 2026-12-26 (`gh run list --workflow fuzz.yml`, empty), so no scheduled fuzzing result is claimed.
- Two versions of a built `pve-exporter` binary remain in git history: 15.5 MB added in `7200809` and 15.7 MB in `c595933`. `92e96d1` removed the file from the tree.
- No SBOM and no third-party license notice file is attached to releases.
- The updater looks for `pve-exporter-linux-arm`, but releases publish `pve-exporter-linux-armv7`, so ARMv7 updates are manual (see [ROADMAP](../ROADMAP.md)).
- The SMART JSON file is read without a size limit (see [threat model](threat-model.md#7-optional-privileged-smart-helper)).
- ~~No bestpractices.dev registration exists.~~ *Superseded 2026-12-29 (see the top update):* the project is registered (project 19032) and the badge is in README.md.

## Dependency licenses

Modules linked into the release binary, from `go list -deps` on `main` at `540dcba` (the project module excluded). Each SPDX identifier was taken from the license file header or clauses in the module cache (`go env GOMODCACHE`) on 2026-12-26.

| Module | Version | SPDX | License file checked |
|--------|---------|------|----------------------|
| `github.com/beorn7/perks` | v1.0.1 | MIT | LICENSE (header) |
| `github.com/cespare/xxhash/v2` | v2.3.0 | MIT | LICENSE.txt (header) |
| `github.com/munnerz/goautoneg` | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause | LICENSE (includes the non-endorsement clause) |
| `github.com/pandatix/go-abnf` | v0.6.0 | MIT | LICENSE ("MIT License") |
| `github.com/prometheus/client_golang` | v1.25.0 | Apache-2.0 | LICENSE (header) |
| `github.com/prometheus/client_model` | v0.6.3 | Apache-2.0 | LICENSE (header) |
| `github.com/prometheus/common` | v0.75.0 | Apache-2.0 | LICENSE (header); NOTICE present |
| `github.com/prometheus/procfs` | v0.23.0 | Apache-2.0 | LICENSE (header); NOTICE present |
| `go.yaml.in/yaml/v4` | v4.0.0 | Apache-2.0 and MIT | LICENSE (Apache-2.0); NOTICE (files ported from libyaml are MIT, copyright Kirill Simonov) |
| `golang.org/x/mod` | v0.44.0 | BSD-3-Clause | LICENSE (includes the non-endorsement clause) |
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause | LICENSE (includes the non-endorsement clause) |
| `golang.org/x/time` | v0.16.0 | BSD-3-Clause | LICENSE (includes the non-endorsement clause) |
| `google.golang.org/protobuf` | v1.36.12 | BSD-3-Clause | LICENSE (includes the non-endorsement clause) |

Go standard library: BSD-3-Clause, bundled with the Go toolchain. The module license files were not compared byte-for-byte with SPDX templates. Whether third-party notices are reproduced in release artifacts is not checked here (see [Known gaps](#known-gaps)).

## Evidence index

Each entry is dated 2026-12-26 unless stated.

- **CI run [51922801483](https://github.com/bigtcze/pve-exporter/actions/runs/51922801483)** (push to `main`, commit `540dcba`, conclusion success, created 2026-12-26T08:37:21Z). Jobs `test`, `security`, `reproducible-build` and `required` succeeded. Run log: `Total statement coverage: 90.5%` (gate 80%); golangci-lint `0 issues`; gosec `Nosec: 5`; the reproducible-build step reports `checksums are byte-identical across two builds`.
- **Local runs** on `540dcba` (this checkout): `mise run test` exit 0; `mise run coverage` exit 0 (90.5%); `mise run repro` exit 0; `GOMAXPROCS=1 mise run fuzz -- 10s` exit 0 (six targets ok); a single target through `mise exec -- go test -fuzz` exit 0.
- **Rebuild and provenance**: on linux/amd64, rebuilds of v1.15.0 (Go 1.27.4), v1.16.0 and v1.17.0 (Go 1.27.5) with `mise install` and `scripts/build-release.sh` (through `mise exec`) matched the published `checksums.txt` (`diff` exit 0). v1.14.4 was not rebuilt. `sha256sum -c --strict` on the published amd64 and armv7 files exit 0. `gh attestation verify` exit 0 for v1.17.0 amd64, arm64 and armv7 online, for each binary and `checksums.txt` with `--bundle release-provenance.intoto.jsonl`, and for amd64 with the strict `--signer-workflow` and `--source-ref` flags. v1.15.0 amd64 and armv7 exit 0. v1.16.0 amd64 exit 0. v1.14.4 amd64 exit 1, HTTP 404.
- **GitHub settings**: default-branch ruleset `27497346` is active with no bypass actors. Effective rules on `main`: deletion, non-fast-forward, required status check `required` (strict), and `pull_request` (0 approvals, review threads resolved). Secret scanning, push protection and Dependabot security updates are disabled. Private vulnerability reporting is enabled. Repository is public. The only collaborator is `bigtcze` (admin).
- **Workflows**: `.github/workflows/required.yml` (jobs `test`, `security`, `reproducible-build`, `debian-package`, aggregate `required`), `.github/workflows/release.yml`, `.github/workflows/scorecard.yml`, `.github/workflows/fuzz.yml`. All `uses:` lines are pinned to full commit SHAs.
- **Local gates**: `mise.toml`, `scripts/check-coverage.sh`, `scripts/build-release.sh`, `scripts/check-reproducible.sh`, `scripts/check-deb.sh`, `scripts/fuzz.sh`.
- **Security documents**: `.github/SECURITY.md`, `docs/security/threat-model.md`.
- **Governance**: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `GOVERNANCE.md`, `docs/ROADMAP.md`.
- **Dependencies**: `go.mod`, `go.sum`, `renovate.json`.

## Best Practices

### Passing criteria (67)

| ID | Level | Status | Evidence / N/A rationale | Owner action |
|---|---|---|---|---|
| `description_good` | MUST | Met | README.md opening section and guide index describe purpose and scope. | — |
| `interact` | MUST | Met | GitHub Issues enabled; CONTRIBUTING.md 'Reporting Bugs and Requesting Features'. | — |
| `contribution` | MUST | Met | CONTRIBUTING.md 'Pull Request Workflow'. | — |
| `contribution_requirements` | SHOULD | Met | CONTRIBUTING.md 'Acceptable Contributions', 'Coding Standards', 'Testing Policy'. | — |
| `floss_license` | MUST | Met | LICENSE (MIT License, Copyright (c) 2025 bigtcze). | — |
| `floss_license_osi` | SUGGESTED | Met | MIT is OSI-approved. | — |
| `license_location` | MUST | Met | LICENSE at repository root. | — |
| `documentation_basics` | MUST | Met | README.md entry point and the guides under docs/admin/, docs/reference/ and docs/development/. | — |
| `documentation_interface` | MUST | Met | docs/admin/configuration.md (YAML keys, environment variables, flags) and docs/reference/metrics.md. | — |
| `sites_https` | MUST | Met | Project channels are github.com over https. `http://` examples in docs/admin/ refer to the local metrics endpoint. | — |
| `discussion` | MUST | Met | GitHub Issues is the public discussion channel (CONTRIBUTING.md). Discussions are disabled. | — |
| `english` | SHOULD | Met | Documentation and issue handling are in English. | — |
| `maintained` | MUST | Met | Commits on `main` in December 2026 (`git log`); Renovate is active (`renovate.json`). | — |
| `repo_public` | MUST | Met | bigtcze/pve-exporter is public (`gh api`, 2026-12-26). | — |
| `repo_track` | MUST | Met | Git history with authors and dates (`git log`). | — |
| `repo_interim` | MUST | Met | Interim changes are commits on `main`; the default branch is publicly readable. | — |
| `repo_distributed` | SUGGESTED | Met | Git is a distributed VCS; the public GitHub repository is cloneable. | — |
| `version_unique` | MUST | Met | Release tags are unique; `pve-exporter -version` prints version, commit and date (main.go). | — |
| `version_semver` | SUGGESTED | Met | Tags follow vMAJOR.MINOR.PATCH (for example v1.14.4). | — |
| `version_tags` | SUGGESTED | Met | Annotated release tags exist (`git tag -l 'v*'`). | — |
| `release_notes` | MUST | Met | release.yml takes release notes from the annotated tag message; v1.14.4 tag subject: "v1.14.4 - Dependency refresh & Go security update". | — |
| `release_notes_vulns` | MUST | Partial | Release notes describe changes. v1.14.4 notes cite CVE-2026-111943 / GO-2026-6809 (Go toolchain); v1.14.1 notes cite GO-2026-5024 (`golang.org/x/sys`). The criterion covers project results, not dependencies, and whether these count as project run-time vulnerabilities was not decided here. | Owner: state each fixed project vulnerability in release notes, with its CVE or advisory ID. |
| `report_process` | MUST | Met | CONTRIBUTING.md 'Reporting Bugs and Requesting Features'. | — |
| `report_tracker` | SHOULD | Met | GitHub Issues is the defect tracker. | — |
| `report_responses` | MUST | Partial | Measured with `gh issue list --state all` on 2026-12-26. Issues #81, #83, #84 and #86 were opened by the maintainer on 2026-12-26 and closed the same day with no comments. No bug report from an outside reporter was submitted in the criterion's window of 2-12 months ago. The only outside issue is #1 (2025-12-06, a feature request, two comments, closed 2025-12-08), which is outside that window. The criterion is therefore not demonstrated, and no response-time commitment exists. | Owner: document a response practice for bug reports. |
| `enhancement_responses` | SHOULD | Partial | Dated evidence: #1 (2025-12-06, feature request from an outside reporter) received two comments and was closed on 2025-12-08. ROADMAP.md says the maintainer decides proposals; no response-time commitment exists. | Owner: document response expectations for enhancements. |
| `report_archive` | MUST | Met | GitHub Issues are publicly searchable and archived. | — |
| `vulnerability_report_process` | MUST | Met | .github/SECURITY.md 'Reporting a Vulnerability' gives the private advisory URL. | — |
| `vulnerability_report_private` | MUST | Met | Private vulnerability reporting enabled (`gh api repos/bigtcze/pve-exporter/private-vulnerability-reporting`, 2026-12-26). | — |
| `vulnerability_report_response` | MUST | Partial | .github/SECURITY.md commits to acknowledgement within 14 days. No response record exists. | Owner: keep the 14-day commitment and record response times. |
| `build` | MUST | Met | `go build -v .` (`mise run build`); scripts/build-release.sh builds the release assets. | — |
| `build_common_tools` | SUGGESTED | Met | Standard Go toolchain with mise, as documented in CONTRIBUTING.md. | — |
| `build_floss_tools` | SHOULD | Met | Go, mise, golangci-lint, gosec, govulncheck, gitleaks, actionlint, ShellCheck and promtool are FLOSS (mise.toml). | — |
| `test` | MUST | Met | `go test -race ./...` (`mise run test`); CI test job in .github/workflows/required.yml. | — |
| `test_invocation` | SHOULD | Met | docs/development/testing.md documents `mise run test` and `mise run coverage`. | — |
| `test_most` | SUGGESTED | Met | Statement coverage 90.5% in CI run [51922801483](https://github.com/bigtcze/pve-exporter/actions/runs/51922801483) (gate 80%). | — |
| `test_continuous_integration` | SUGGESTED | Met | required.yml test job runs on pull requests and pushes to `main`. | — |
| `test_policy` | MUST | Met | CONTRIBUTING.md 'Testing Policy': new behaviour needs tests; bug fixes need regression tests. | — |
| `tests_are_added` | MUST | Met | Both feature commits in v1.16.0 added tests: e2c7e05 `feat(selfupdate)` (`selfupdate_test.go`) and edb07ad `feat(collector)` (`collector/local_sources_test.go`), found with `git log v1.15.0..v1.16.0`. | — |
| `tests_documented_added` | SUGGESTED | Met | CONTRIBUTING.md 'Testing Policy' documents when tests are added. | — |
| `warnings` | MUST | Met | golangci-lint (default linters, includes govet) reports 0 issues in CI run 51922801483. | — |
| `warnings_fixed` | MUST | Met | golangci-lint reports no findings in CI run 51922801483. | — |
| `warnings_strict` | SUGGESTED | Partial | Default golangci-lint linter set only; no stricter set and no `.golangci` config. | Owner (optional): choose a stricter linter set. |
| `know_secure_design` | MUST | Owner | Evidence: docs/security/threat-model.md. The knowledge itself requires maintainer attestation. | Owner: attest secure-design knowledge. |
| `know_common_errors` | MUST | Owner | Supporting evidence: gosec and golangci-lint in CI; threat-model.md. The knowledge requires maintainer attestation. | Owner: attest common-error knowledge. |
| `crypto_published` | MUST | Met | Only Go standard library crypto: crypto/tls (TLS) and crypto/sha256 (checksums). Both are published algorithms. | — |
| `crypto_call` | SHOULD | N/A | No custom cryptography; the project calls standard library functions only. | — |
| `crypto_floss` | MUST | Met | Go standard library is BSD-3-Clause (FLOSS). | — |
| `crypto_keylength` | MUST | Met | The project generates no keys. TLS key parameters are negotiated by Go crypto/tls with the Proxmox server. | — |
| `crypto_working` | MUST | Met | crypto/tls (TLS to Proxmox and GitHub) and SHA-256 (update checksums); no deprecated primitives in project code. | — |
| `crypto_weaknesses` | SHOULD | Met | Project configures no cipher suites or algorithms; Go stdlib defaults apply. | — |
| `crypto_pfs` | SHOULD | N/A | Cipher-suite selection is not configured by the project; forward secrecy depends on the server and Go defaults. | — |
| `crypto_password_storage` | MUST | N/A | The project stores no user passwords. Operator-supplied Proxmox credentials come from the config file or environment (config/config.go). | — |
| `crypto_random` | MUST | N/A | The project generates no random values or keys (no `crypto/rand` or `math/rand` imports in non-test code). | — |
| `delivery_mitm` | MUST | Met | Release downloads and self-update use HTTPS to api.github.com and github.com (selfupdate.go). | — |
| `delivery_unsigned` | MUST | Met | Checksums are fetched only over HTTPS. Install and update steps use `https://github.com/...`, and self-update uses `https://api.github.com` and the release `browser_download_url`. No `http://` URL exists in non-test Go code. Checksums and binary share one channel, so this is transport integrity; publisher authentication comes from attestations (v1.15.0 and later). | — |
| `vulnerabilities_fixed_60_days` | MUST | Partial | govulncheck runs in CI and reports no known vulnerabilities (run 51922801483, `security` job). Time-to-fix for past advisories was not measured. | Owner: track future advisories against the 60-day target. |
| `vulnerabilities_critical_fixed` | SHOULD | Partial | No critical vulnerabilities found by govulncheck now; critical-fix history was not measured. | — |
| `no_leaked_credentials` | MUST | Met | `gitleaks git --redact .` runs in the CI security job and reports no leaks (run 51922801483). `config.yml` is gitignored. | Owner: enable GitHub secret scanning and push protection (disabled today). |
| `static_analysis` | MUST | Met | gosec, golangci-lint and govulncheck run in CI (required.yml `test` and `security` jobs; run 51922801483). | — |
| `static_analysis_common_vulnerabilities` | SUGGESTED | Met | gosec covers common Go vulnerability classes; 5 findings are triaged with `#nosec` justifications, 0 open. | — |
| `static_analysis_fixed` | MUST | Met | gosec reports 0 open findings; each finding was fixed or justified with a `#nosec` comment. | — |
| `static_analysis_often` | SUGGESTED | Met | Static analysis runs on every pull request and push to `main`, and weekly (required.yml schedule). | — |
| `dynamic_analysis` | SUGGESTED | Partial | Criterion (en.yml): a dynamic analysis tool that varies inputs, or an automated test suite with at least 80% branch coverage. Six fuzz targets exist (PR #78, merged 2026-12-26) and passed a local 10-second run on 2026-12-26. They were added after v1.17.0 (2026-12-20), and the scheduled fuzz workflow has not run. Coverage is measured as statement coverage (90.5%), not branch coverage. | Owner (optional): confirm the scheduled fuzz run completes. |
| `dynamic_analysis_unsafe` | SUGGESTED | N/A | No C/C++ code in the repository, cgo is disabled in release builds (`CGO_ENABLED=0`), and project packages do not import `unsafe`. | — |
| `dynamic_analysis_enable_assertions` | SUGGESTED | Unmet | No assertion-based runtime checks are used; Go has no assert facility. | Owner (optional): decide whether to add assertion-style checks. |
| `dynamic_analysis_fixed` | MUST | Met | The race detector runs in CI test job; run 51922801483 passed. | — |

### Silver criteria (55)

| ID | Level | Status | Evidence / N/A rationale | Owner action |
|---|---|---|---|---|
| `achieve_passing` | MUST | Unmet | *Superseded 2026-12-29 (see the top update):* the public entry shows `achieve_passing_status` Met (and `badge_level` passing); registration is no longer open. The Silver level is `achieve_silver_status`, Unmet there. The 2026-12-26 text follows: the badge requires registration at bestpractices.dev, which has not happened, and all Passing MUST criteria to be met. Passing has open items (see Passing table). | ~~Owner: register at bestpractices.dev, complete the self-assessment, and close the open Passing MUST items.~~ *Registration done 2026-12-29 (see the top update). Closing the Passing MUST items is not reassessed here.* |
| `contribution_requirements` | MUST | Met | CONTRIBUTING.md 'Acceptable Contributions' and 'Testing Policy'. | — |
| `dco` | SHOULD | Owner | DCO sign-off is documented as not required (CONTRIBUTING.md 'Developer Certificate of Origin'). | Owner: decide whether to require DCO sign-off. |
| `governance` | MUST | Met | GOVERNANCE.md: roles, decision making, review and merge, releases, continuity. | — |
| `code_of_conduct` | MUST | Met | CODE_OF_CONDUCT.md (adapted from Contributor Covenant 2.1); reports go through .github/SECURITY.md. | — |
| `roles_responsibilities` | MUST | Met | GOVERNANCE.md 'Roles' (single maintainer, contributors, Renovate). | — |
| `access_continuity` | MUST | Unmet | No second maintainer and no documented access-recovery arrangement (GOVERNANCE.md 'Continuity'). | Owner: name a second maintainer or document recovery arrangements. |
| `bus_factor` | SHOULD | Unmet | Single maintainer (GOVERNANCE.md). | Owner: add a second maintainer or a documented successor. |
| `documentation_roadmap` | MUST | Met | docs/ROADMAP.md: maintenance mode, priorities, known limitations. | — |
| `documentation_architecture` | MUST | Met | AGENTS.md and .agents/ARCHITECTURE.md describe components and data flow. | — |
| `documentation_security` | MUST | Met | .github/SECURITY.md, docs/security/threat-model.md, and the README 'Security' section. | — |
| `documentation_quick_start` | MUST | Met | docs/admin/install.md (systemd installation) is the quick-start path. | — |
| `documentation_current` | MUST | Met | docs/admin/install.md, docs/admin/update.md and docs/development/release.md match the release assets of v1.17.0 and the commands in scripts/build-release.sh and release.yml (checked 2026-12-26). They also describe Debian package assets, which v1.17.0 and earlier do not attach; those were not checked against a published release. | — |
| `documentation_achievements` | MUST | Partial | *Superseded 2026-12-29 (see the top update):* the Best Practices badge is in README.md (line 6). The text below is the 2026-12-26 wording: The Scorecard badge is in README.md (line 5) and renders from the public Scorecard API. No Best Practices badge (not registered). | ~~Owner: add the Best Practices badge after registration.~~ *Done 2026-12-29 (see the top update).* |
| `accessibility_best_practices` | SHOULD | N/A | The only user-facing UI is a minimal informational HTML page with text links; no accessibility assessment applies to this scope. | — |
| `internationalization` | SHOULD | N/A | English-only; no translatable user interface. | — |
| `sites_password_security` | MUST | N/A | The project operates no website with login or password handling; GitHub hosts it. | — |
| `maintenance_or_update` | MUST | Met | Renovate keeps dependencies and Actions current (renovate.json); releases are cut from `main` by tag. | — |
| `report_tracker` | MUST | Met | GitHub Issues is the defect tracker. | — |
| `vulnerability_report_credit` | MUST | Met | .github/SECURITY.md commits to credit reporters unless they decline. | — |
| `vulnerability_response_process` | MUST | Met | .github/SECURITY.md 'What to Expect' describes acknowledgement, triage, fix and coordinated disclosure. | — |
| `coding_standards` | MUST | Met | CONTRIBUTING.md 'Coding Standards' (gofmt, Effective Go, Go Code Review Comments). | — |
| `coding_standards_enforced` | MUST | Met | required.yml test job runs `gofmt` and fails on unformatted files (step 'Check gofmt'); golangci-lint runs in the same job. | — |
| `build_standard_variables` | MUST | N/A | Go build via `go build` and mise; no autotools-style build variables apply. Release variables are documented in scripts/build-release.sh. | — |
| `build_preserve_debug` | SHOULD | Partial | Release binaries are built with `-s -w` (symbols stripped) by design. Local `go build` keeps debug info. | Owner: decide whether release builds should keep debug info. |
| `build_non_recursive` | MUST | Met | Makefile and mise tasks invoke go and scripts directly. | — |
| `build_repeatable` | MUST | Met | scripts/check-reproducible.sh builds committed HEAD twice and compares checksums; the required.yml reproducible-build job runs it (run 51922801483). | — |
| `installation_common` | MUST | Met | docs/admin/install.md (systemd installation) with release binaries and a systemd unit, and the Debian package with the packaged unit. | — |
| `installation_standard_variables` | MUST | N/A | Single binary installed to a documented path: `/usr/local/bin/pve-exporter` for the manual install, `/usr/bin/pve-exporter` for the Debian package; no configurable install prefix is provided. | — |
| `installation_development_quick` | MUST | Met | CONTRIBUTING.md 'Local Commands': `mise install` and `mise run verify`. | — |
| `external_dependencies` | MUST | Met | go.mod and go.sum list all dependencies; `go list -deps` shows 13 linked third-party modules (see Dependency licenses). | — |
| `dependency_monitoring` | MUST | Met | Renovate monitors Go modules and GitHub Actions (renovate.json); required.yml runs govulncheck weekly. | — |
| `updateable_reused_components` | MUST | Met | Renovate updates dependencies (for example commits a4ea685 for golang.org/x/sys and b8df3c6 for prometheus/common); modules pinned in go.mod. | — |
| `interfaces_current` | SHOULD | Met | go.mod targets Go 1.27.5 and Renovate tracks the Go version (commit 718b637). | — |
| `automated_integration_testing` | MUST | Met | Criterion (official en.yml text): an automated test suite MUST be applied on each check-in to a shared repository and MUST report success or failure. CI runs the suite on every pull request and push to `main` (run 51922801483, test job). | — |
| `regression_tests_added50` | MUST | Met | Proxy measure from commit history, not a full bug inventory. Five bug-fix commits on `main` since 2026-06-26 (see method note); four of them (bfc61cd, ec58956, d12daa5, 5d7b9a1) added test code. 4 of 5 is 80%, above the 50% threshold. See [method note](#regression-test-measurement). | — |
| `test_statement_coverage80` | MUST | Met | Statement coverage 90.5% in CI run 51922801483 and in local `mise run coverage` (2026-12-26); gate at 80%. | — |
| `test_policy_mandated` | MUST | Met | CONTRIBUTING.md 'Testing Policy'; required.yml enforces the coverage gate. | — |
| `tests_documented_added` | MUST | Met | CONTRIBUTING.md documents that new behaviour needs tests and bug fixes need regression tests. | — |
| `warnings_strict` | MUST | Partial | Default golangci-lint set; no stricter warnings set enabled. | Owner (optional): choose a stricter linter set. |
| `implement_secure_design` | MUST | Met | docs/security/threat-model.md traces each mitigation to code and tests. | — |
| `crypto_weaknesses` | MUST | Met | No weak algorithms configured or used by the project; TLS parameters use Go defaults. | — |
| `crypto_algorithm_agility` | SHOULD | N/A | The project selects no algorithms; crypto/tls and crypto/sha256 defaults apply. | — |
| `crypto_credential_agility` | MUST | Met | Credentials change via config file or environment (`PVE_TOKEN_ID`, `PVE_TOKEN_SECRET`, `PVE_PASSWORD`); a restart is required (docs/admin/configuration.md). | — |
| `crypto_used_network` | SHOULD | Met | Network use is crypto/tls to the Proxmox API and HTTPS to GitHub for self-update. | — |
| `crypto_tls12` | SHOULD | Met | The project does not set `MinVersion`; Go's client default minimum is TLS 1.2. | — |
| `crypto_certificate_verification` | MUST | Unmet | Criterion (official en.yml text): TLS certificate verification must be performed by default when using TLS, including on subresources. Default is `insecure_skip_verify: true` (config/config.go, `PVE_INSECURE_SKIP_VERIFY`), so the Proxmox API client does not verify certificates by default. Met only when an operator sets `insecure_skip_verify: false`. | Owner: decide on a compatibility-managed default change (see owner action 13). |
| `crypto_verification_private` | MUST | Unmet | Criterion (official en.yml text): before sending HTTP headers with private information (such as secure cookies), TLS certificate verification must be performed. With the default, the exporter sends `Authorization: PVEAPIToken=...`, and password-login cookies and CSRF tokens (collector/api.go), without verification. Met only when an operator sets `insecure_skip_verify: false`. | Owner: same decision as `crypto_certificate_verification`. |
| `signed_releases` | MUST | Partial | Criterion (official en.yml text): releases MUST be cryptographically signed, with a documented process for obtaining keys and verifying signatures. v1.15.0 and later carry keyless Sigstore build-provenance attestations that `gh attestation verify` checks (documented in release.md). Tags are not GPG-signed, and no signing key is published. | Owner: decide whether attestations meet the criterion; otherwise publish a key (owner action 9). |
| `version_tags_signed` | SUGGESTED | Unmet | Release tags are annotated but not GPG-signed (`git cat-file -p v1.17.0` contains no PGP block). | Owner (optional): enable tag signing. |
| `input_validation` | MUST | Met | Config validation (config/config.go: token ID format, auth required); `normalizeAPIHost` and `buildAPIURL` reject invalid hosts and paths; `apiPathf` escapes segments (collector/api_path.go). | — |
| `hardening` | SHOULD | Met | Release builds use `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`; HTTP server timeouts (main.go); bounded responses and downloads; systemd example in docs/admin/install.md uses `ProtectSystem=strict` and a dedicated user. | — |
| `assurance_case` | MUST | Met | docs/security/threat-model.md is the assurance case, with trust boundaries, mitigations and residual risks. | — |
| `static_analysis_common_vulnerabilities` | MUST | Met | gosec in CI covers common Go vulnerability classes; findings are triaged with `#nosec` justifications. | — |
| `dynamic_analysis_unsafe` | MUST | N/A | Same as the Passing row: no C/C++ code, cgo disabled in release builds, no `unsafe` in project packages. | — |

### Regression test measurement

`regression_tests_added50` asks for regression tests for at least 50% of bugs fixed in the last six months. Not every fix has an issue, so the population cannot come from the issue tracker alone. It is taken from commit history: the commits whose subject starts with `fix` on `main` since 2026-06-26 (`git log --since=2026-06-26 --no-merges --grep='^fix'`), measured on 2026-12-26.

Excluded: b8df3c6 and 9c51a86 (dependency updates) and 53b1f65 (release pipeline). The five remaining commits are 5d7b9a1, bfc61cd, ec58956, d12daa5 and 82171c8. Each commit was checked for added or modified `_test.go` files and test functions. 82171c8 modified fixtures (`collector/testdata/complete_scrape.prom`, `collector/testdata/node_status.json`) and added no test file. GitHub links issues #81, #83, #84 and #86 to the pull requests merged as bfc61cd (#82), ec58956 (#87), 82171c8 (#89) and d12daa5 (#88). 5d7b9a1 has no linked issue. Counting all eight `fix` commits instead gives 4 of 8 (50%), which still meets the threshold. This is a proxy, not a full bug inventory.

## OpenSSF Baseline Level 1 (25 IDs)

| ID | Level | Status | Evidence / N/A rationale | Owner action |
|---|---|---|---|---|
| `OSPS-AC-01.01` | MUST | Owner | Not verifiable through the API. MFA for the maintainer account is attested by the owner. | Owner: attest MFA for the bigtcze account. |
| `OSPS-AC-02.01` | MUST | Owner | Criterion: when a new collaborator is added, the VCS MUST require manual permission assignment or restrict permissions to the lowest privileges by default. The only collaborator is the admin owner (gh API, 2026-12-26). The default role offered to an invitee was not checked. | Owner: confirm the default role and assign any new collaborator a minimal role manually. |
| `OSPS-AC-03.01` | MUST | Met | Criterion: when a direct commit is attempted on the primary branch, an enforcement mechanism MUST prevent the change from being applied. Ruleset `27497346` (active, no bypass actors) has the `pull_request` rule, and effective rules on `main` show it (gh API, 2026-12-26). The rule is configuration evidence; no direct push was attempted. Approvals are not required (`required_approving_review_count` 0), which the criterion does not ask for. | — |
| `OSPS-AC-03.02` | MUST | Met | Ruleset `27497346` blocks branch deletion and non-fast-forward pushes (gh API, 2026-12-26). | — |
| `OSPS-BR-01.01` | MUST | Met | release.yml and required.yml pass untrusted event metadata through `env:`, not in `run:` blocks. No `pull_request_target` trigger. | — |
| `OSPS-BR-01.02` | MUST | N/A | Criterion retired upstream (`Retired` in ossf/security-baseline, PR 443). | — |
| `OSPS-BR-01.03` | MUST | Met | required.yml uses the `pull_request` trigger (not `pull_request_target`), `permissions: contents: read`, and `persist-credentials: false`. | — |
| `OSPS-BR-03.01` | MUST | Met | Project channels are github.com over https. | — |
| `OSPS-BR-03.02` | MUST | Met | Release assets and checksums are fetched over HTTPS (TLS-authenticated). Attestations cover v1.15.0 and later. | — |
| `OSPS-BR-07.01` | MUST | Partial | Criterion: the project MUST prevent unintentional storage of unencrypted sensitive data in the VCS. gitleaks runs in CI and locally, but GitHub secret scanning and push protection are disabled, so pushes are not blocked. | Owner: enable secret scanning and push protection. |
| `OSPS-DO-01.01` | MUST | Met | The guides under docs/admin/ and docs/reference/metrics.md are the user guide for installation, configuration, metrics and updates. | — |
| `OSPS-DO-02.01` | MUST | Met | CONTRIBUTING.md 'Reporting Bugs and Requesting Features' guides defect reporting. | — |
| `OSPS-GV-02.01` | MUST | Met | GitHub Issues is the public discussion mechanism (CONTRIBUTING.md). | — |
| `OSPS-GV-03.01` | MUST | Met | CONTRIBUTING.md explains the contribution process. | — |
| `OSPS-LE-02.01` | MUST | Met | MIT License (OSI-approved). | — |
| `OSPS-LE-02.02` | MUST | Met | MIT License; LICENSE is in the released v1.17.0 source tree (`git ls-tree v1.17.0 LICENSE`). | — |
| `OSPS-LE-03.01` | MUST | Met | LICENSE file at repository root. | — |
| `OSPS-LE-03.02` | MUST | Met | LICENSE is in the released source tree (`git ls-tree v1.17.0 LICENSE`). | — |
| `OSPS-QA-01.01` | MUST | Met | Repository is public (gh API). | — |
| `OSPS-QA-01.02` | MUST | Met | Public git history with authors and dates. | — |
| `OSPS-QA-02.01` | MUST | Met | go.mod and go.sum list direct and indirect dependencies. | — |
| `OSPS-QA-04.01` | MUST | N/A | Single repository; no multi-repository project list applies. | — |
| `OSPS-QA-05.01` | MUST | Partial | Criterion: the VCS MUST NOT contain generated executable artifacts. The current tree has no executable artifacts (no `100755` binaries; `git ls-files` MIME check). History still contains a `pve-exporter` binary, added in `7200809` (15.5 MB), replaced in `c595933` (15.7 MB) and removed in `92e96d1`, all on 2025-12-04. | Owner (decision): whether to rewrite history. |
| `OSPS-QA-05.02` | MUST | Partial | Criterion: the VCS MUST NOT contain unreviewable binary artifacts. The current tree has no executable binaries. The only binary-format tracked file found by extension is `docs/images/grafana-dashboard.png`, an image, which the criterion excludes. The historical binaries are the same gap as OSPS-QA-05.01. | Owner (decision): see OSPS-QA-05.01. |
| `OSPS-VM-02.01` | MUST | Met | .github/SECURITY.md provides the private advisory channel as the security contact. | — |
