"""agentd's Rust BUILD macros: one test target per tests/*.rs, as cargo has.

Until the shared tsok_rules module exists (practice §4.8), the macros live
here. Third-party deps come from Cargo.toml through crate_universe; a BUILD
file never repeats a version.
"""

load("@crates//:defs.bzl", "aliases", "all_crate_deps")
load("@rules_rust//rust:defs.bzl", "rust_test")

# Every feature of agentd-core and agentd-cli: what `cargo test
# --all-features` builds, and what the test targets here build.
ALL_FEATURES = [
    "a2a",
    "aauth",
    "cel",
    "companies",
    "config-watch",
    "cron",
    "decrypt",
    "exec",
    "hot-reload",
    "internal-mocks",
    "mcp-events",
    "metrics",
    "mock-models",
    "oauth",
    "oci",
    "otel",
    "sign",
    "tls",
    "wimse",
    "x402",
    "xaa",
]

# What a release binary is built with: release.yml's FEATURES, plus the
# default `tls`. release_matrix.rs holds the two lists equal.
RELEASE_FEATURES = [
    "a2a",
    "aauth",
    "cel",
    "companies",
    "config-watch",
    "cron",
    "decrypt",
    "hot-reload",
    "mcp-events",
    "metrics",
    "mock-models",
    "oauth",
    "oci",
    "otel",
    "sign",
    "tls",
    "wimse",
    "x402",
    "xaa",
]

def integration_tests(package, version, deps = [], shared = [], data = [], env = {}, rustc_env = {}, tags = [], size = "large", crate_features = []):
    """One rust_test per tests/*.rs file of the package.

    The tests read CARGO_MANIFEST_DIR at run time to find fixtures and other
    files of the repository. Under Bazel a test runs in its runfiles tree,
    whose root is the workspace root, so the manifest dir is the package's
    path from there.

    Args:
        package: the package path, e.g. "libs/net".
        version: the crate's version, CARGO_PKG_VERSION of the test crates.
        deps: workspace crates the tests use, besides the crate's own deps.
        shared: modules every test crate includes (tests/common/**).
        data: files the tests read at run time.
        env: run-time environment.
        rustc_env: extra compile-time environment.
        tags: tags for every test.
        size: the Bazel test size.
        crate_features: cfg features the test crates are compiled with.
    """
    for t in native.glob(["tests/*.rs"]):
        rust_test(
            name = t[len("tests/"):-len(".rs")],
            srcs = [t] + shared,
            aliases = aliases(),
            crate_features = crate_features,
            crate_root = t,
            data = data,
            edition = "2024",
            env = env,
            proc_macro_deps = all_crate_deps(proc_macro = True, proc_macro_dev = True),
            rustc_env = dict({"CARGO_MANIFEST_DIR": package}, **rustc_env),
            size = size,
            tags = tags,
            version = version,
            deps = deps + all_crate_deps(normal = True, normal_dev = True),
        )
