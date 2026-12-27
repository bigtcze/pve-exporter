# Release and distribution quality

This contract defines **how** a release is qualified; it does not prescribe **when** a release is scheduled.

- Preserve semantic versioning, existing release-tag workflow and meaningful annotated-tag release notes. Review release source and verify tests/race checks/lint and independent quality findings before tagging.
- `release.yml` is tag-triggered and publishes only after these checks pass, before any attestation or GitHub Release is created: the tag is a stable `vMAJOR.MINOR.PATCH` (no pre-release, build metadata or other `v*` names); it is an annotated tag object; its commit equals the checked-out `GITHUB_SHA`; the tag message has a non-empty subject and a body that is not a placeholder (`scripts/release-notes.sh`); and the same commit has a successful `required.yml` push run on `main`. Release notes are passed to the release step as a file, verbatim.
- Build and actually verify the currently documented Linux binaries: amd64, arm64 and ARMv7, plus matching `checksums.txt`. From the first release after v1.17.0, also `pve-exporter_<version>_{amd64,arm64,armhf}.deb` and `pve-smart-collector.sh`, listed in `checksums.txt` and attested. Asset names, architectures and checksums are public installation/update contracts.
- Verify the published GitHub release exists, its files are downloadable, checksums match the uploaded bytes, documentation is current, and the result corresponds to the approved source commit.
- Assess Go toolchain and dependency changes for binary compatibility and supported host environments.
- Test/manual-review installer and self-update behavior relevant to the changes, including expected failures. The known ARMv7 self-update name mismatch remains a documented limitation until fixed and independently verified.
- Attestation and `gh attestation verify` of every asset complete before the release step publishes anything.
- Do not ship an empty release or invent verification evidence. Include honest operator-facing notes and any required upgrade, restart, migration or rollback caveats.
