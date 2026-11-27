#!/usr/bin/env python3
"""Link the reusable JNI bridge to one prebuilt Android Coppice engine library.

The engine can be libcoppice_mobile.so or an application aggregate exposing the
same C ABI. Package BOTH libraries with the Kotlin sources and consumer rules.
No fixture/test service is compiled or linked by this tool.
"""
from pathlib import Path
import argparse
import os
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def build(abi, engine, output):
    engine = engine.resolve(strict=True)
    if not re.fullmatch(r"lib[a-zA-Z0-9_]+\.so", engine.name):
        raise ValueError("Engine must be a libNAME.so shared library")
    sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / "Library/Android/sdk"))
    ndk = Path(os.environ.get("ANDROID_NDK_HOME", sdk / "ndk/27.1.12297006"))
    binaries = list((ndk / "toolchains/llvm/prebuilt").glob("*/bin"))
    if len(binaries) != 1:
        raise ValueError("Set ANDROID_NDK_HOME to the installed Android NDK")
    target = {"arm64-v8a": "aarch64-linux-android", "x86_64": "x86_64-linux-android"}[abi]
    output.parent.mkdir(parents=True, exist_ok=True)
    jni = ROOT / "mobile/android/jni"
    subprocess.run([str(binaries[0] / f"{target}28-clang"), "-std=c11", "-fPIC", "-shared",
                    "-Wall", "-Wextra", "-Werror", "-Wl,--no-undefined", "-Wl,-z,relro,-z,now",
                    "-Wl,-z,max-page-size=16384", "-Wl,-z,common-page-size=16384",
                    "-Wl,-soname,libcoppice_mobile_jni.so", "-I", str(ROOT / "include"),
                    str(jni / "coppice_mobile_jni.c"), str(jni / "coppice_android_keystore.c"),
                    "-L", str(engine.parent), "-l" + engine.name[3:-3], "-o", str(output)], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--abi", choices=["arm64-v8a", "x86_64"], required=True)
    parser.add_argument("--engine", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.abi, args.engine, args.output)
