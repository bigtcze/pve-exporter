# Engineering guardrails

- Maintain the existing Proxmox/Prometheus exporter; no routine rewrite, unwanted new architecture, runtime database, GUI or privilege escalation.
- Do not silently change public metrics, types, units, labels, CLI/configuration, supported binaries or documented service behavior.
- Preserve feature behavior and security constraints while upgrading Go, modules, Actions or lint tools. Understand upstream breaking changes instead of blindly merging or endlessly retrying CI.
- Do not commit secrets; do not require live Proxmox hosts, production disks, root-only resources or external paid services in CI.
- Work via reviewable PRs. Do not directly bypass required checks, suppress lint/race failures, weaken assertions or fabricate validation/release evidence.
- Fundamental product, security or metrics contracts change only after explicit authorization and meaningful independent review.
- Avoid scope creep from speculative roadmaps, automatic backlog generation and maintenance-only refactors without concrete value.
- Contract changes (`.agents/`, metrics, configuration, release assets) need an owner-authorized issue before the PR.
- Keep `mise.lock` and `go.sum` consistent with the tool and module inputs they pin. Go is not in `mise.lock` (see `docs/development/development.md`).
- Do not force-push or rewrite pushed history. Squash-and-merge and merge commits keep the existing `Signed-off-by` lines in their original order and add the operator's own; rebase merges keep each commit's own sign-offs unchanged and add none.
- Preserve unrelated user work in the tree and in history: do not discard, overwrite or revert changes you did not make.
- DCO 1.1: every commit carries a `Signed-off-by` line for the responsible operator's own identity (`git commit -s`). Never add one for another person, and never rewrite pushed history to add one. See `CONTRIBUTING.md`.
