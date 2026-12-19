# SPDX-License-Identifier: AGPL-3.0-only
#
# The hosted web UI (code.agentd.dev) as a static image.
#
# What ships here is a THIN CLIENT and nothing else: one JS bundle, a shell and
# a stylesheet. There is no server-side state, no proxy to anyone's daemon, and
# no credential ever reaches this container — the page talks to the user's own
# agentd directly from their browser, so a compromise of this host leaks static
# assets and nothing more. That property is the reason it can be public at all,
# and it is worth keeping: do not add a backend to this image.
#
#   docker build -f apps/interface/Dockerfile -t agentd-ui apps/interface/
#   docker run --rm -p 8080:8080 agentd-ui
#   docker run --rm -p 8080:8080 -e AGENTD_UI_MEDIA_ORIGINS=https://cdn.example.com agentd-ui

FROM node:26-alpine AS build
WORKDIR /src
# Install with the lockfile so a build is reproducible from the committed tree.
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build

# `nginx-unprivileged` listens on 8080 as a non-root user, which is what most
# schedulers want and avoids a CAP_NET_BIND_SERVICE just to serve files.
FROM nginxinc/nginx-unprivileged:1.31-alpine
COPY --from=build /src/dist/web /usr/share/nginx/html
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
# AGENTD_UI_MEDIA_ORIGINS (https origins for A2UI images, video and audio) is
# checked and written for nginx by this step before it starts; unset, media
# loads from this host only.
COPY --chmod=0755 deploy/agentd-media-origins.sh /docker-entrypoint.d/40-agentd-media-origins.sh
USER root
RUN mkdir -p /etc/nginx/agentd-media && chown 101:0 /etc/nginx/agentd-media
USER 101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
