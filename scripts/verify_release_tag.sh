#!/usr/bin/env bash
set -euo pipefail

test -n "${TRUSTED_RELEASE_KEYS:-}"
test -n "${TRUSTED_FINGERPRINTS:-}"
[[ "${GITHUB_REF:-}" =~ ^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]
test "$(git cat-file -t "$GITHUB_REF")" = tag
test "$(git rev-parse "$GITHUB_REF^{commit}")" = "$(git rev-parse HEAD)"
if [[ "${1:-}" == --canary ]]; then
  test "${UPLOAD:-}" = false
  git merge-base --is-ancestor HEAD refs/remotes/origin/v0.6-platform
else
  git merge-base --is-ancestor HEAD refs/remotes/origin/main
fi

export GNUPGHOME
GNUPGHOME="$(mktemp -d)"
trap 'rm -rf "$GNUPGHOME"' EXIT
printf '%s\n' "$TRUSTED_RELEASE_KEYS" | gpg --batch --import
signature="$(git verify-tag --raw "$GITHUB_REF" 2>&1)"
fingerprint="$(printf '%s\n' "$signature" | awk '/^\[GNUPG:\] VALIDSIG / {print $NF}')"
[[ "$fingerprint" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]]
printf '%s\n' "$TRUSTED_FINGERPRINTS" | tr ' ,' '\n\n' | grep -Fxq "$fingerprint"
printf 'Verified signed tag %s at %s\n' "${GITHUB_REF#refs/tags/}" "$(git rev-parse HEAD)"
