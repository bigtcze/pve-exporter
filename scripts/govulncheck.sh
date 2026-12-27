#!/usr/bin/env bash
# Usage: scripts/govulncheck.sh                 full scan (exit status from govulncheck)
#        scripts/govulncheck.sh --new-since BASE_REF
#
# Full mode runs `govulncheck ./...` with its normal text output and exit status,
# so it fails when govulncheck reports a vulnerability. It does not filter
# findings. Used by mise run security, the push-to-main and scheduled CI runs,
# and release gating.
#
# --new-since BASE_REF is for pull requests. It reports only symbol-level
# (called) findings that exist on the checked-out HEAD but not on BASE_REF, so an
# advisory published after the base commit cannot break an unrelated PR. A
# finding is identified by its advisory id and the vulnerable symbol, so a new
# call to an already-known vulnerability still fails. Imported-only and
# module-level findings are ignored in this mode. Each tree is scanned with the
# Go toolchain its own go.mod declares, so a base on an older Go is not scanned
# with the head's newer stdlib. Any scan error or unreadable output fails the
# check (fail closed).
#
# govulncheck -format json exits 0 even when it reports findings, so findings are
# read from the JSON stream, not from the exit status.
set -euo pipefail

fail() {
  echo "govulncheck: $*" >&2; exit 1
}

# jq reads the JSON stream. Fail with a clear message rather than a bare
# "command not found" from inside a command substitution.
command -v jq >/dev/null || fail "jq not found on PATH (install it with mise install)"

# toolchain_of DIR: prints the Go toolchain that the module at DIR asks for: its
# toolchain line when present (the preferred toolchain), otherwise its go line.
# "toolchain default" means no pin, so the go line is used. A go line without a
# patch number (go 1.27) names go1.27.0, the first release of that line.
# GOTOOLCHAIN=auto would instead run the newer installed Go, so a base module
# with an older go line would be scanned as stdlib of the head's Go version.
# GOTOOLCHAIN=local makes reading go.mod itself never start a download.
toolchain_of() {
  local dir="$1" v go_line tc
  v="$(cd "$dir" && GOTOOLCHAIN=local go mod edit -json)" || fail "cannot read go.mod in $dir"
  tc="$(jq -r '.Toolchain // empty' <<<"$v")"
  [[ "$tc" == "default" ]] && tc=""
  go_line="$(jq -r '.Go // empty' <<<"$v")"
  v="${tc:-$go_line}"
  [[ -n "$v" ]] || fail "no go or toolchain line in $dir/go.mod"
  v="${v#go}"
  # Two-part versions name the first patch release of that line.
  [[ "$v" =~ ^[0-9]+\.[0-9]+$ ]] && v="$v.0"
  printf 'go%s\n' "$v"
}

# findings_of DIR: prints sorted "OSV symbol" lines for symbol-level findings in
# the module at DIR. The scan runs under the toolchain that the module's own
# go.mod declares, so each side of a comparison sees the stdlib it would build
# with. Exits non-zero when the scan or the JSON is unusable.
findings_of() {
  local dir="$1" out status=0 toolchain
  toolchain="$(toolchain_of "$dir")"
  out="$(mktemp "${TMPDIR:-/tmp}/govulncheck-out.XXXXXX")"
  (cd "$dir" && GOTOOLCHAIN="$toolchain" govulncheck -format json ./...) >"$out" 2>"$out.err" || status=$?
  if [[ "$status" -ne 0 ]]; then
    cat "$out.err" >&2
    rm -f "$out" "$out.err"
    fail "govulncheck failed in $dir (exit $status)"
  fi
  # Every line must be a JSON object, or the stream is unusable.
  if ! jq -e -s 'all(type == "object")' "$out" >/dev/null 2>&1; then
    rm -f "$out" "$out.err"
    fail "govulncheck produced unreadable JSON in $dir"
  fi
  # govulncheck always emits a config message first. Without one (for example
  # empty output with exit 0), nothing was scanned, so the result is not a pass.
  if ! jq -e -s 'any(.[]; has("config"))' "$out" >/dev/null 2>&1; then
    rm -f "$out" "$out.err"
    fail "govulncheck produced no config message in $dir; the scan did not run"
  fi
  # The receiver is part of the symbol: a call to (*Other).Parse is not the same
  # finding as a call to (*Dec).Parse.
  if ! jq -r 'select(has("finding")) | .finding
      | select(any(.trace[]?; .function? != null))
      | "\(.osv) \(.trace[0].package // .trace[0].module)#\(if .trace[0].receiver then "(*" + .trace[0].receiver + ")." else "" end)\(.trace[0].function)"' \
    "$out" | sort -u; then
    rm -f "$out" "$out.err"
    fail "could not read findings from govulncheck output in $dir"
  fi
  rm -f "$out" "$out.err"
}

if [[ $# -eq 0 ]]; then
  exec govulncheck ./...
fi

if [[ $# -ne 2 || "$1" != "--new-since" ]]; then
  echo "usage: $0 [--new-since BASE_REF]" >&2
  exit 2
fi
base_ref="$2"

repo_root="$(git rev-parse --show-toplevel)"
base_sha="$(git rev-parse --verify --quiet "${base_ref}^{commit}")" || fail "base ref not found: $base_ref"
head_sha="$(git rev-parse --verify HEAD)"

work="$(mktemp -d "${TMPDIR:-/tmp}/govulncheck-base.XXXXXX")"
cleanup() {
  git -C "$repo_root" worktree remove --force "$work/base" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

head_file="$work/head.txt"
base_file="$work/base.txt"
findings_of "$repo_root" >"$head_file"
git -C "$repo_root" worktree add --detach --quiet "$work/base" "$base_sha"
findings_of "$work/base" >"$base_file"

new="$(comm -23 "$head_file" "$base_file")"
inherited="$(comm -12 "$head_file" "$base_file" | wc -l)"

if [[ -n "$new" ]]; then
  echo "govulncheck: called vulnerabilities introduced since $base_sha (head $head_sha):" >&2
  while IFS= read -r line; do
    echo "  $line" >&2
  done <<<"$new"
  exit 1
fi

echo "govulncheck: no new called vulnerabilities (inherited from base: $inherited)."
