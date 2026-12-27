#!/bin/sh
# Prints README.md for a package registry: the links to files and the images, relative in the repository, point to the
# release tag. crates.io would look for them inside the directory of the crate, and npm does not have them.
# Usage: registry-readme.sh <owner/repo> <tag>
set -eu
cd "$(dirname "$0")/.."

blob="https://github.com/$1/blob/$2"
cdn="https://cdn.jsdelivr.net/gh/$1@$2"
out="$(sed -e "s#src=\"assets/#src=\"$cdn/assets/#g" -e "s#](\([A-Za-z][^):]*\))#]($blob/\1)#g" README.md)"
if printf '%s\n' "$out" | grep -nE '\]\([A-Za-z][^):]*\)|src="assets/' >&2; then
  echo "README.md still has relative links" >&2
  exit 1
fi
printf '%s\n' "$out"
