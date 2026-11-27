#!/usr/bin/env python3
"""Offline Kotlin/fault-model and Android JNI compile checks (no emulator required).

Uses kotlinc if installed, or cached Kotlin 2.1.20 Gradle artifacts. Override with
KOTLIN_COMPILER_CLASSPATH (all compiler dependencies) and KOTLIN_STDLIB. Uses
ANDROID_HOME/ANDROID_NDK_HOME or the usual macOS SDK location. This does not
qualify Android Keystore hardware, system recovery, or process locking on a device.
"""
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / "build" / "android-check"
BUILD.mkdir(parents=True, exist_ok=True)
CACHE = Path.home() / ".gradle/caches/modules-2/files-2.1"


def cached(group, artifact, version):
    matches = list((CACHE / group / artifact / version).glob(f"*/{artifact}-{version}.jar"))
    if len(matches) != 1:
        raise SystemExit(f"Need cached {artifact} {version}, or set compiler environment variables")
    return str(matches[0])


def run(args):
    subprocess.run([str(arg) for arg in args], check=True, cwd=ROOT)


stdlib = os.environ.get("KOTLIN_STDLIB") or cached("org.jetbrains.kotlin", "kotlin-stdlib", "2.1.20")
annotations = cached("org.jetbrains", "annotations", "13.0")
if shutil.which("kotlinc"):
    compiler = ["kotlinc"]
else:
    compiler_cp = os.environ.get("KOTLIN_COMPILER_CLASSPATH")
    if not compiler_cp:
        jars = [cached("org.jetbrains.kotlin", a, "2.1.20") for a in
                ["kotlin-compiler-embeddable", "kotlin-script-runtime", "kotlin-reflect"]]
        jars += [stdlib, annotations, cached("org.jetbrains.intellij.deps", "trove4j", "1.0.20200330")]
        # Compiler uses kotlinx.coroutines internally; it is not a library dependency.
        available = sorted((CACHE / "org.jetbrains.kotlinx/kotlinx-coroutines-core-jvm").glob("*/*/*.jar"))
        if not available:
            raise SystemExit("Missing cached compiler dependency kotlinx-coroutines-core-jvm")
        jars.append(str(available[-1]))
        compiler_cp = os.pathsep.join(jars)
    compiler = ["java", "-cp", compiler_cp, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler"]
flags = ["-no-stdlib", "-no-reflect", "-jvm-target", "1.8", "-Werror"]
sources = ROOT / "mobile/android/src/main/kotlin/org/coppice/client"
test = ROOT / "mobile/android/src/test/kotlin/org/coppice/client/SealedKeyStoreTest.kt"
test_classes = BUILD / "tests"
run(compiler + flags + ["-classpath", os.pathsep.join([stdlib, annotations]), "-d", test_classes,
                        sources / "SealedKeyStore.kt", test])
run(["java", "-cp", os.pathsep.join([str(test_classes), stdlib]), "org.coppice.client.SealedKeyStoreTestKt"])
sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / "Library/Android/sdk"))
android_jar = sdk / "platforms/android-28/android.jar"
run(compiler + flags + ["-classpath", os.pathsep.join([stdlib, annotations, str(android_jar)]),
                        "-d", BUILD / "android", *sorted(sources.glob("*.kt"))])
ndk = Path(os.environ.get("ANDROID_NDK_HOME", sdk / "ndk/27.1.12297006"))
prebuilt = next((ndk / "toolchains/llvm/prebuilt").iterdir())
for target in ["aarch64-linux-android28", "x86_64-linux-android28"]:
    for source in ["coppice_android_keystore", "coppice_mobile_jni"]:
        run([prebuilt / f"bin/{target}-clang", "-std=c11", "-Wall", "-Wextra", "-Werror",
             "-fPIC", "-I", ROOT / "include", "-c", ROOT / f"mobile/android/jni/{source}.c",
             "-o", BUILD / f"{target}-{source}.o"])
print("Android API 28 Kotlin and arm64/x86_64 JNI compile checks passed")
