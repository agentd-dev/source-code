#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Check what a release is about to ship: each archive holds a static binary of
# the architecture in its name beside LICENSE and NOTICE, the binary carries the
# list of its crates, and the image holds the same two binaries.
#
#   tools/release/verify-dist.sh <directory of archives> <OCI layout>
set -euo pipefail
dist="$1" layout="$2"
fail() { echo "::error::verify-dist: $*" >&2; exit 1; }

# The crates in a binary's .dep-v0 section (dep_list.bzl), one `name version` a
# line. Without it every SBOM made of the binary is empty.
crates() {
  local at size
  read -r at size < <(readelf -SW "$1" | sed -n 's/^ *\[ *[0-9]*\] \.dep-v0 *//p' | awk '{print $3, $4}') || return 1
  python3 -Ic 'import sys, zlib
f = open(sys.argv[1], "rb")
f.seek(int(sys.argv[2], 16))
sys.stdout.write(zlib.decompress(f.read(int(sys.argv[3], 16))).decode())' "$1" "$at" "$size" \
    | jq -r '.packages[] | "\(.name) \(.version)"'
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
n=0
for a in "$dist"/agentd-v*-unknown-linux-musl.tar.gz; do
  case "$a" in
    *-x86_64-unknown-linux-musl.tar.gz) want='ELF 64-bit.*x86-64.*static' arch=amd64 ;;
    *-aarch64-unknown-linux-musl.tar.gz) want='ELF 64-bit.*ARM aarch64.*static' arch=arm64 ;;
    *) fail "$a: not a target we ship" ;;
  esac
  mkdir "$work/$arch"
  tar -xzf "$a" -C "$work/$arch"
  got="$(cd "$work/$arch" && find . -mindepth 1 | LC_ALL=C sort | tr '\n' ' ')"
  [ "$got" = "./LICENSE ./NOTICE ./agentd " ] || fail "$a holds $got"
  [ -x "$work/$arch/agentd" ] || fail "$a: agentd is not executable"
  desc="$(file -b "$work/$arch/agentd")"
  grep -Eq "$want" <<<"$desc" || fail "$a: $desc"
  list="$work/$arch.crates"
  crates "$work/$arch/agentd" > "$list" || fail "$a: agentd does not name its crates"
  version="$(basename "$a")" version="${version#agentd-v}" version="${version%-*-unknown-linux-musl.tar.gz}"
  for c in "agentd-cli ${version//./\\.}" 'rustls [0-9].*' 'aws-lc-sys [0-9].*' 'serde_json [0-9].*'; do
    grep -qx "$c" "$list" || fail "$a: agentd's list of $(wc -l < "$list") crates has no '$c'"
  done
  echo "ok $(basename "$a"): names its $(wc -l < "$list") crates"
  echo "ok $(basename "$a"): $(stat -c %s "$work/$arch/agentd") bytes, $desc"
  n=$((n + 1))
done
[ "$n" = 2 ] || fail "$n archives, not 2"

blob() { echo "$layout/blobs/${1/://}"; }
index="$(blob "$(jq -r '.manifests[0].digest' "$layout/index.json")")"
for arch in amd64 arm64; do
  manifest="$(jq -r --arg a "$arch" '.manifests[] | select(.platform.architecture == $a) | .digest' "$index")"
  [ -n "$manifest" ] || fail "the image has no linux/$arch"
  mkdir "$work/image-$arch"
  while read -r layer; do
    tar -xf "$(blob "$layer")" -C "$work/image-$arch"
  done < <(jq -r '.layers[].digest' "$(blob "$manifest")")
  for f in agentd:agentd usr/share/doc/agentd/LICENSE:LICENSE usr/share/doc/agentd/NOTICE:NOTICE; do
    cmp "$work/image-$arch/${f%%:*}" "$work/$arch/${f##*:}" || fail "the $arch image's ${f%%:*} is not the archive's"
  done
  user="$(jq -r .config.User "$(blob "$(jq -r .config.digest "$(blob "$manifest")")")")"
  [ "$user" = 65532:65532 ] || fail "the $arch image runs as '$user'"
  echo "ok image linux/$arch: the archive's binary, uid 65532"
done
