#!/usr/bin/env bash
# Build and publish a release from our own machines, without GitHub Actions.
# Thin wrapper: the logic lives in the sibling devtools repo, parameterized by
# this repo's .devtools.conf; what each target builds is ci/unix/release.sh.
set -euo pipefail
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
devtools="${DEVTOOLS_DIR:-$repo_root/../devtools}"
[ -f "$devtools/release/publish-release.sh" ] || {
  printf '%s\n' \
    "error: devtools not found at $devtools" \
    "  git clone git@github.com:andrewtheguy/devtools.git $repo_root/../devtools" \
    "  (or set DEVTOOLS_DIR)" >&2
  exit 1
}
DEVTOOLS_REPO_ROOT="$repo_root" exec "$devtools/release/publish-release.sh" "$@"
