"""What a release build is told, as files: the binary's and the image's."""

load("@bazel_skylib//rules:common_settings.bzl", "BuildSettingInfo")

_REVISION = {
    "_revision": attr.label(default = "//tools/release:revision"),
}

def _revision_env_impl(ctx):
    sha = ctx.attr._revision[BuildSettingInfo].value
    out = ctx.actions.declare_file(ctx.label.name + ".env")
    ctx.actions.write(out, "AGENTD_REVISION=%s\nAGENTD_SOURCE_MODIFIED=false\n" % sha if sha else "")
    return [DefaultInfo(files = depset([out]))]

revision_env = rule(
    implementation = _revision_env_impl,
    attrs = _REVISION,
    doc = "The environment build_info.rs reads: the commit, or nothing.",
)

def _image_labels_impl(ctx):
    labels = {
        "dev.agentd.features": ",".join(sorted(ctx.attr.features_on)),
        "org.opencontainers.image.base.name": "scratch",
        "org.opencontainers.image.description": "Minimal, MCP-native, reactive agent runtime — one static binary for k8s.",
        "org.opencontainers.image.documentation": "https://github.com/agentd-dev/source-code/blob/main/docs/deployment.md",
        "org.opencontainers.image.licenses": "AGPL-3.0-only",
        "org.opencontainers.image.revision": ctx.attr._revision[BuildSettingInfo].value or "unknown",
        "org.opencontainers.image.source": "https://github.com/agentd-dev/source-code",
        "org.opencontainers.image.title": "agentd",
        "org.opencontainers.image.version": ctx.attr.version,
    }
    out = ctx.actions.declare_file(ctx.label.name + ".txt")
    ctx.actions.write(out, "".join(["%s=%s\n" % (k, v) for k, v in labels.items()]))
    return [DefaultInfo(files = depset([out]))]

image_labels = rule(
    implementation = _image_labels_impl,
    attrs = dict(
        _REVISION,
        features_on = attr.string_list(doc = "The features the binary reports."),
        version = attr.string(mandatory = True),
    ),
    doc = "The official image's labels, one key=value per line.",
)

def _to_platform_impl(_settings, attr):
    return {"//command_line_option:platforms": [str(attr.platform)]}

_to_platform = transition(
    implementation = _to_platform_impl,
    inputs = [],
    outputs = ["//command_line_option:platforms"],
)

def _for_platform_impl(ctx):
    return [DefaultInfo(files = depset(transitive = [s[DefaultInfo].files for s in ctx.attr.srcs]))]

for_platform = rule(
    implementation = _for_platform_impl,
    attrs = {
        "platform": attr.label(mandatory = True),
        "srcs": attr.label_list(cfg = _to_platform, mandatory = True),
    },
    doc = """Targets built for one platform, as oci_image_index builds an image's.

    The same transition on both sides makes one configuration, so an archive
    and the image hold one binary, compiled once. With --config=<triple> the
    archive would be a build of its own, and not byte for byte the image's.
    """,
)
