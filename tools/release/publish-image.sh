#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Publish one release image, logged in to its registry: push, tag, sign
# (cosign, keyless) and attest an SPDX SBOM. Prints the digest as a step
# output. release.yml's `images` job runs it for both images.
#
#   IMAGE     ghcr.io/<owner>/agentd or …/agentd-builder
#   VERSION   1.36.0
#   CHANNEL   stable, rc or canary
#   REVISION  the release commit
set -euo pipefail
: "${IMAGE:?}" "${VERSION:?}" "${CHANNEL:?}" "${REVISION:?}"
crane() { bazel run --ui_event_filters=-info,-stdout,-stderr --noshow_progress @multitool//tools/crane:cwd -- "$@"; }

tags=("$VERSION-${REVISION:0:7}")
if [ "$CHANNEL" = stable ]; then
  tags+=("${VERSION%.*}" "${VERSION%%.*}" latest)
else
  tags+=("$CHANNEL")
fi

case "$IMAGE" in
  */agentd)
    # The layout the build job made and checked.
    mkdir -p "$RUNNER_TEMP/layout"
    tar -xf "$RUNNER_TEMP/image/image.tar" -C "$RUNNER_TEMP/layout"
    crane push "$RUNNER_TEMP/layout" "$IMAGE:$VERSION"
    ;;
  */agentd-builder)
    # One image per architecture, saved by its native runner.
    for arch in amd64 arm64; do
      tar="$RUNNER_TEMP/builder/builder-$arch.tar"
      zstd -dq --rm "$tar.zst" -o "$tar"
      crane push "$tar" "$IMAGE:$VERSION-$arch"
      rm "$tar"
    done
    docker buildx imagetools create -t "$IMAGE:$VERSION" "$IMAGE:$VERSION-amd64" "$IMAGE:$VERSION-arm64"
    ;;
  *) echo "::error::unknown image $IMAGE"; exit 1 ;;
esac
digest="$(crane digest "$IMAGE:$VERSION")"
[[ "$digest" == sha256:* ]] || { echo "::error::no digest for $IMAGE:$VERSION"; exit 1; }
for t in "${tags[@]}"; do crane tag "$IMAGE@$digest" "$t"; done

cosign sign --yes "$IMAGE@$digest"
syft scan "registry:$IMAGE@$digest" --quiet -o "spdx-json=$RUNNER_TEMP/sbom.spdx.json"
# An SBOM that names nothing but the image itself says nothing about it.
jq -e '.packages | length > 1' "$RUNNER_TEMP/sbom.spdx.json" > /dev/null \
  || { echo "::error::the SBOM of $IMAGE@$digest lists no packages"; exit 1; }
cosign attest --yes --predicate "$RUNNER_TEMP/sbom.spdx.json" --type spdxjson "$IMAGE@$digest"

echo "digest=$digest" >> "$GITHUB_OUTPUT"
echo "Pushed $IMAGE@$digest as $VERSION ${tags[*]}" | tee -a "$GITHUB_STEP_SUMMARY"
