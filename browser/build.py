#!/usr/bin/env python3
"""Build the public account verifier, or with --client the protected browser client, from the
SDK's pinned Rust and C sources."""
import argparse
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", type=Path, default=ROOT.parent / "build/browser")
parser.add_argument("--client", action="store_true",
                    help="build coppice-client.wasm (accounts, owners, endpoints) instead of the verifier")
parser.add_argument("--clippy", action="store_true",
                    help="lint the selected module's crates for wasm32 with warnings denied instead of building")
arguments = parser.parse_args()
out = arguments.output.resolve()
out.mkdir(parents=True, exist_ok=True)

# CMake and Cargo both need an executable for these compound Zig driver commands.
for name, command in {"cc": "cc -target wasm32-wasi", "ar": "ar", "ranlib": "ranlib"}.items():
    wrapper = out / ("zig-" + name)
    contents = '#!/bin/sh\nexec zig ' + command + ' "$@"\n'
    if not wrapper.exists() or wrapper.read_text() != contents:
        with TemporaryDirectory(dir=out) as staging:
            pending = Path(staging) / wrapper.name
            pending.write_text(contents)
            pending.chmod(0o755)
            pending.replace(wrapper)

env = dict(
    os.environ,
    CARGO_TARGET_DIR=str(out / "target"),
    CARGO_PROFILE_RELEASE_PANIC="abort",
    CMAKE_TOOLCHAIN_FILE_wasm32_unknown_unknown=str(ROOT / "toolchain.cmake"),
    CC_wasm32_unknown_unknown=str(out / "zig-cc"),
    AR_wasm32_unknown_unknown=str(out / "zig-ar"),
    CFLAGS_wasm32_unknown_unknown="-O2",
    CRATE_CC_NO_DEFAULTS="1",
    COPPICE_BROWSER_TOOLS=str(out),
    ZIG_GLOBAL_CACHE_DIR=str(out / "zig-cache"),
)
if arguments.client:
    # The full SDK: SQLite (sqlite-wasm-rs), the engine and liboqs key generation, signing and
    # KEM. Imports come only from the worker's `coppice_host` module and wasi stubs.
    package, archive_name, destination = ("coppice-browser-client", "libcoppice_browser_client.a",
                                          out / "coppice-client.wasm")
    exports = ["coppice_alloc", "coppice_release", "coppice_start", "coppice_request", "coppice_stop"]
    limits = ["-Wl,-z,stack-size=8388608", "-Wl,--max-memory=1073741824"]
else:
    package, archive_name, destination = ("coppice-browser", "libcoppice_browser.a",
                                          out / "coppice-verifier.wasm")
    exports = ["coppice_verifier_buffer", "coppice_verify_statement", "coppice_verify_child_group",
               "coppice_verify_group_document"]
    limits = ["-Wl,-z,stack-size=2097152", "-Wl,--max-memory=33554432"]
if arguments.clippy:
    lint = ["-p", package] + (["-p", "coppice-mobile", "-p", "coppice", "-p", "coppice-client"] if arguments.client else [])
    subprocess.run(["cargo", "clippy", "--locked", "--offline", "--target", "wasm32-unknown-unknown", *lint,
                    "--", "-D", "warnings"], cwd=ROOT, env=env, check=True)
    raise SystemExit(0)
subprocess.run(
    ["cargo", "build", "--locked", "--offline", "--release", "--lib", "-p", package,
     "--target", "wasm32-unknown-unknown"],
    cwd=ROOT, env=env, check=True,
)
archive = out / "target/wasm32-unknown-unknown/release" / archive_name
with TemporaryDirectory(dir=out) as staging:
    module = Path(staging) / destination.name
    subprocess.run(
        ["zig", "cc", "-target", "wasm32-wasi", "-Oz", "-mexec-model=reactor"]
        + ["-Wl,--export=" + name for name in exports]
        + ["-Wl,--strip-all"] + limits + [str(archive), "-o", str(module)],
        env=env, check=True,
    )
    module.replace(destination)
print(destination)
