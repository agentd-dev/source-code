#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# main takes the release commit (docs/adrs/0006): a fast-forward when main has
# not moved since the cut, a pull request when it has. Never a force.
#
#   REF  the release commit, checked out    TAG  its tag
set -euo pipefail
: "${REF:?}" "${TAG:?}"

node tools/release/version.mjs check "$REF"

git fetch -q origin main
if git merge-base --is-ancestor "$REF" origin/main; then
  echo "main has $TAG already"
elif git merge-base --is-ancestor origin/main "$REF" && git push origin "$REF:refs/heads/main"; then
  echo "main is at $TAG" | tee -a "$GITHUB_STEP_SUMMARY"
else
  git push origin "$REF:refs/heads/release/$TAG"
  gh pr create --base main --head "release/$TAG" --title "chore(release): $TAG" \
    --body "main moved while $TAG was being released, so it could not take the release commit as a fast-forward. This brings the version, the lockfiles and the changelog."
  echo "::warning::main moved during the release; merge the pull request for $TAG"
fi
