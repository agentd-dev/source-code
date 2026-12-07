#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
#
# The image's entrypoint step (run from /docker-entrypoint.d before nginx
# starts): AGENTD_UI_MEDIA_ORIGINS names the https origins the page may load
# A2UI media from — images, video, audio — separated by spaces or commas. Each
# must be exactly an https origin, `https://host` or `https://host:port`, in
# ASCII (an international name as its punycode `xn--` form). Anything else
# stops the container: a page that silently shows no images is a worse
# surprise than a refusal that names the entry. Unset, nothing is written and
# media loads from this host only.
set -eu
# `*` must stay a character, never a file name pattern.
set -f
dir=/etc/nginx/agentd-media
src=""
for o in $(printf '%s' "${AGENTD_UI_MEDIA_ORIGINS:-}" | tr ',' ' '); do
  lower=$(printf '%s' "${o%/}" | tr 'A-Z' 'a-z')
  if ! printf '%s\n' "$lower" | grep -Eqx 'https://(([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]*[a-z0-9])?|\[[0-9a-f:.]+\])(:[0-9]{1,5})?'; then
    echo "agentd-ui: media origin \"$o\" in AGENTD_UI_MEDIA_ORIGINS is not an https:// origin (https://host or https://host:port, no path or wildcard)" >&2
    exit 1
  fi
  case " $src " in
    *" $lower "*) ;;
    *) src="$src $lower" ;;
  esac
done
if [ -n "$src" ]; then
  printf 'set $agentd_media_src "%s";\n' "$src" > "$dir/media.conf"
  echo "agentd-ui: A2UI media may load from:$src"
else
  rm -f "$dir/media.conf"
fi
