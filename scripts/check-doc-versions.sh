#!/bin/sh
# Fails when a snippet in the docs names a Strig version that is not the workspace version.
# A snippet may give the full version (0.10.0) or a prefix of it on a dot boundary (0.10).
set -eu
cd "$(dirname "$0")/.."

version="$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version = "\(.*\)"/\1/p}' Cargo.toml)"
test -n "$version"

files="$(git ls-files 'README*.md' 'crates/*/README.md' 'bindings/*/README.md' 'docs/*.md' 'playground/README.md' 'editors/*/README.md')"
status=0

# ok <cited>: the cited version is the workspace version or one of its dot-boundary prefixes.
ok() {
  case "$version." in "$1".*) return 0 ;; esac
  return 1
}

report() {
  echo "$1:$2: cites $3, the workspace is at $version" >&2
  status=1
}

# Dependency snippets: strig = "X", strig-sync = { version = "X", ... }, and the same for the other crates.
# shellcheck disable=SC2086
grep -nHE '^strig(-[a-z]+)? *= *("[0-9]|\{[^}]*version *= *"[0-9])' $files | while IFS=: read -r file line text; do
  cited="$(printf '%s' "$text" | sed -n 's/^strig[a-z-]* *= *\(\|{[^}]*version *= *\)"\([0-9][0-9.]*\)".*/\2/p')"
  ok "$cited" || echo "$file:$line:$cited"
done > "${TMPDIR:-/tmp}/doc-versions.$$" || true

# The GitHub Action and the Go module are pinned by tag, the action also by its version input.
# shellcheck disable=SC2086
{
  grep -noE 'Strig/\.github/actions/strig-test@v[0-9][0-9.]*|bindings/go@v[0-9][0-9.]*|version: [0-9][0-9.]*$' $files /dev/null || true
} | while IFS=: read -r file line text; do
  cited="$(printf '%s' "$text" | sed 's/.*[@v ]\([0-9][0-9.]*\)$/\1/')"
  ok "$cited" || echo "$file:$line:$cited"
done >> "${TMPDIR:-/tmp}/doc-versions.$$" || true

if [ -s "${TMPDIR:-/tmp}/doc-versions.$$" ]; then
  while IFS=: read -r file line cited; do report "$file" "$line" "$cited"; done < "${TMPDIR:-/tmp}/doc-versions.$$"
  status=1
fi
rm -f "${TMPDIR:-/tmp}/doc-versions.$$"

# A document must not announce a release that does not exist yet as installable.
# shellcheck disable=SC2086
if grep -nHE 'strig[a-z-]* *= *(\{ *version *= *)?"1\.0|strig@1\.0|<version>1\.0\.0</version>|bindings/go@v1\.0' $files; then
  echo "a snippet cites 1.0 but the workspace is at $version" >&2
  status=1
fi

if [ "$status" -eq 0 ]; then echo "doc versions match the workspace ($version)"; fi
exit "$status"
