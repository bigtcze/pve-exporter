#!/usr/bin/env bash
# Usage: scripts/release-notes.sh TAG OUTFILE
#
# Validates the annotated release tag refs/tags/TAG before publication and
# writes its message body verbatim to OUTFILE. Prints the tag subject (the
# release name) on stdout. Exits non-zero with ::error:: on stderr otherwise.
#
# Requires GITHUB_SHA, the commit the release workflow checked out. Tag content
# is only read with git and written to a file; it is never evaluated.
set -euo pipefail

fail() {
  echo "::error::$*" >&2
  exit 1
}

if [[ $# -ne 2 ]]; then
  echo "usage: $0 TAG OUTFILE" >&2
  exit 2
fi
tag="$1"
outfile="$2"

stable_re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
if [[ ! $tag =~ $stable_re ]]; then
  fail "tag '$tag' is not a stable SemVer release tag (expected vMAJOR.MINOR.PATCH)"
fi

ref="refs/tags/$tag"
if [[ "$(git cat-file -t "$ref" 2>/dev/null || true)" != tag ]]; then
  fail "$ref must be an annotated tag object; lightweight tags are not released"
fi

if [[ -z "${GITHUB_SHA:-}" ]]; then
  fail "GITHUB_SHA is not set"
fi
tagged_commit="$(git rev-parse --verify --quiet "$ref^{commit}")"
if [[ "$tagged_commit" != "$GITHUB_SHA" ]]; then
  fail "$ref points to $tagged_commit, but the workflow checked out $GITHUB_SHA"
fi

subject="$(git for-each-ref --format='%(contents:subject)' "$ref")"
if [[ -z "${subject//[[:space:]]/}" ]]; then
  fail "$ref has an empty message subject"
fi

# for-each-ref terminates each formatted record with one newline; drop only that
# byte so the body is exactly the tag message body.
git for-each-ref --format='%(contents:body)' "$ref" | head -c -1 > "$outfile"

# Trim surrounding whitespace from the body for the checks below (no eval).
body="$(cat "$outfile")"
trimmed="${body#"${body%%[![:space:]]*}"}"
trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"

if [[ -z "$trimmed" ]]; then
  fail "$ref has an empty message body; add release notes to the annotated tag"
fi
if [[ "$trimmed" == "$subject" ]]; then
  fail "$ref message body repeats the subject; add release notes to the annotated tag"
fi
case "${trimmed,,}" in
  todo | tbd | wip | placeholder | "release notes" | changelog | n/a | none)
    fail "$ref message body is a placeholder ('$trimmed'); write real release notes"
    ;;
esac

printf '%s\n' "$subject"
