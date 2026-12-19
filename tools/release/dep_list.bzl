"""The crates a binary links, as the `.dep-v0` section scanners read.

cargo-auditable defined the format: a zlib stream over
`{"packages": [{"name", "version", "source", "dependencies", "root"}]}`,
`dependencies` being indices into `packages`. syft, trivy and grype read it
from the binary, so an SBOM of the archive or of the image names the crates
in it. The list is read off the build graph: the target's own features and
platform, and no build script, procedural macro or test dependency.
"""

load("@rules_rust//rust:defs.bzl", "rust_common")

_CratesInfo = provider(
    doc = "What a Rust target links.",
    fields = {
        "direct": "list[str]: the packages it depends on, as `name version`; a third-party crate is itself.",
        "packages": "depset[struct]: every package below, with its `id` and `deps`.",
    },
)

_NAME_TAG = "crate-name="

def _crates_aspect_impl(target, ctx):
    if rust_common.crate_info not in target or ctx.rule.kind == "rust_proc_macro":
        return []
    below = [d[_CratesInfo] for d in getattr(ctx.rule.attr, "deps", []) if _CratesInfo in d]
    direct = sorted({id: None for b in below for id in b.direct}.keys())
    packages = [b.packages for b in below]

    # crate_universe tags a third-party crate with its package name. A crate
    # of this workspace has no tag: its dependencies are the binary's.
    names = [t[len(_NAME_TAG):] for t in ctx.rule.attr.tags if t.startswith(_NAME_TAG)]
    if not names:
        return [_CratesInfo(direct = direct, packages = depset(transitive = packages))]
    id = "%s %s" % (names[0], ctx.rule.attr.version)
    return [_CratesInfo(
        direct = [id],
        packages = depset([struct(id = id, deps = tuple(direct))], transitive = packages),
    )]

_crates_aspect = aspect(
    implementation = _crates_aspect_impl,
    attr_aspects = ["deps"],
)

def _dep_list_impl(ctx):
    root = "%s %s" % (ctx.attr.package, ctx.attr.version)
    deps = {}
    direct = {}
    for d in ctx.attr.deps:
        if _CratesInfo in d:
            direct.update({id: None for id in d[_CratesInfo].direct})
            for p in d[_CratesInfo].packages.to_list():
                deps[p.id] = p.deps
    deps[root] = direct.keys()
    ids = sorted(deps.keys())
    index = {id: i for i, id in enumerate(ids)}
    packages = []
    for id in ids:
        name, version = id.split(" ")
        p = {"name": name, "version": version, "source": "local" if id == root else "crates.io"}
        if deps[id]:
            p["dependencies"] = sorted([index[d] for d in deps[id]])
        if id == root:
            p["root"] = True
        packages.append(p)

    text = ctx.actions.declare_file(ctx.label.name + ".json")
    ctx.actions.write(text, json.encode({"packages": packages}))
    section = ctx.actions.declare_file(ctx.label.name + ".zlib")
    ctx.actions.run(
        executable = ctx.executable._zlib,
        arguments = [text.path, section.path],
        inputs = [text],
        outputs = [section],
        mnemonic = "DepList",
    )
    env = ctx.actions.declare_file(ctx.label.name + ".env")
    ctx.actions.write(env, "AGENTD_DEP_LIST=${pwd}/%s\n" % section.path)
    return [
        DefaultInfo(files = depset([section])),
        OutputGroupInfo(env = depset([env]), json = depset([text])),
    ]

dep_list = rule(
    implementation = _dep_list_impl,
    attrs = {
        "deps": attr.label_list(
            aspects = [_crates_aspect],
            doc = "The binary's own `deps`.",
            mandatory = True,
        ),
        "package": attr.string(doc = "The binary's package: the list's root.", mandatory = True),
        "version": attr.string(mandatory = True),
        "_zlib": attr.label(cfg = "exec", default = "//tools/release:zlib", executable = True),
    },
    doc = """The section's bytes. The output group `env` is the rustc environment
    file that tells build_info.rs where they are (AGENTD_DEP_LIST), and `json`
    is the list as text.""",
)
