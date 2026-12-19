#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build what a release ships, and check it: both archives and the image.
# release.yml's `build` job and ci.yml's `static-binary` job run it, so a pull
# request builds what a release would.
#
#   tools/release/build-dist.sh <output directory> [bazel config, default ci]
#
# Writes <out>/dist/agentd-v<version>-<triple>.tar.gz and <out>/image/image.tar
# (an OCI layout). REVISION, when set, is the commit the binary names.
set -euo pipefail
out="$1" config="${2:-ci}"
mkdir -p "$out/dist" "$out/image"
flags=("--config=$config" --config=release "--//tools/release:revision=${REVISION:-}")
files() { bazel cquery "$1" "${flags[@]}" --output=files 2>/dev/null; }

# One build: both targets are compiled for the same two platforms, so the
# archives and the image share each binary (tools/release/defs.bzl).
bazel build //apps/agentd:dist //apps/agentd:image "${flags[@]}"
for f in $(files //apps/agentd:dist); do cp -f "$f" "$out/dist/"; done
layout="$(files //apps/agentd:image)"
tools/release/verify-dist.sh "$out/dist" "$layout"
tar -chf "$out/image/image.tar" -C "$layout" .
