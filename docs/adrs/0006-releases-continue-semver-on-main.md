# 0006. Releases continue semver, and `main` carries the version

- Status: accepted
- Date: 2026-12-19
- Deciders: Andrii Tsok, that versions continue semver and manifests carry them. How `main` takes
  the release commit and the Dockerfile build of the builder image are the implementation's
  choices, and await confirmation.

## Context

Releases were cut by hand: edit the version in every file that states it, commit, push a tag, and three
workflows (`release.yml`, `npm.yml`, `publish-crate.yml`) published from it with registry tokens
kept as secrets. The binaries came from `cross`, the images from the Dockerfile under emulation.

The tsok engineering practice has one release engine: conventional commits since the last tag decide
the version, a release App writes it into one commit and pushes the tag, Bazel builds what ships, and
the registries trust the workflow by OIDC. In its section 8.1 the cut pushes tags only, and the
manifests on the branch stay at `0.0.0`.

## Decision

`release.yml` is the one release workflow, as the practice has it, run by hand on `main`. A dry run
is the default. It departs from the practice in two places.

**`main` carries the real version.** agentd's versions continue from 1.35.0. The engine takes the
last version from the `v*` tags. When everything is published, the `main` job fast-forwards `main` to the release
commit with the release App's token, when `tools/release/version.mjs check` has shown that the
commit changes versions, lockfiles and the changelog and nothing else. If `main` moved meanwhile,
the job opens a pull request with the commit. It never forces.

The reason is who reads the branch. The docs on agentd.dev are built from `main` and name the
release a reader installs. `cargo install --git`, a build from a checkout and `--version` in a bug
report all say which release the source is. `0.0.0` would make each of these wrong.

**The builder image is built from the Dockerfile**, natively on each architecture. What it ships is
a cargo toolchain, the vendored source and a compiled target directory, so that someone can build
agentd with their own features, offline. A Bazel target could only wrap those same cargo commands.
The Dockerfile's last stage, an agentd image of your own, stays with it for a machine that has
docker and nothing else. The released `agentd` image and the archives are Bazel targets.

Also decided here:

- One project in `tools/release/projects.json`. The crate, the archives, both images and the npm
  package ship under one tag and one version.
- `version.mjs` writes the version into the docs. It leaves history as it is ("up to v1.35.0"),
  turns "from the next release" into the version, and names the changelog's `Unreleased` section.
  The changelog stays written by people; the commit list is used only when nobody wrote a section.
- A real release needs `CI / gate` to have passed on the commit, then runs `cargo deny` again and
  the tests that read versions on the cut itself.
- Nothing but the tag is public until every artifact is built and checked. The registries come after
  the GitHub Release, its archives and both images. `main` takes the release commit last, because
  that push deploys the docs on agentd.dev, which name the version a reader installs.
- `packaging/` and `skills/` stay at the root. `packaging/` holds what is neither an app nor a
  library: the builder's files, the systemd unit, the Debian script and the SchemaStore entries
  (which were `contrib/`). `skills/agentd` is at the path that skill installers read.

## Consequences

- The signing identity of a release is `release.yml@refs/heads/main`. Up to v1.35.0 it was
  `release.yml@refs/tags/<tag>`. The docs give a pattern that accepts both.
- The release App may push to `main` past the branch rules. That path is one job, in the `release`
  environment, behind the check above.
- crate_universe resolves dependencies for every platform at once, so three third-party crates get
  additive features in the Bazel build that cargo leaves off for Linux: `jiff-core` (`default`,
  `tz-fat`), `serde` (`alloc`) and `simdutf8` (`std`). None comes from a test-only feature of
  agentd, and agentd itself is compiled with the release set alone.
- The x86_64 binary is larger than the one `cross` built: 21,239,584 bytes against 19,928,864, from
  the same source, features and compiler, with the same `--build-info` and `--help`. Both are
  static-PIE. Every Rust crate is compiled at `opt-level=z` in both, and building the C code at
  `-Os` recovers only 0.1 MB, so the cause is not known.
- Each archive and the image share one binary: both are built through the same platform transition,
  and `tools/release/verify-dist.sh` compares them byte for byte.
