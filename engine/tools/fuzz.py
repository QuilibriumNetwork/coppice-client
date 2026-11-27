#!/usr/bin/env python3
"""Run instrumented fuzz targets with the pinned, startup-tested ASan toolchain.

The older 2025-12 nightly runtime hangs before main on the local macOS 26 host.
The separately named toolchain does not change a developer's default Rust toolchain.
"""
import argparse
import os
import shutil
from pathlib import Path
import subprocess
import tempfile

TOOLCHAIN = "nightly-2026-10-30"
ROOT = Path(__file__).resolve().parents[1]

def runtime_environment():
    env = os.environ.copy()
    sysroot = Path(subprocess.check_output(["rustc", "+" + TOOLCHAIN, "--print", "sysroot"], text=True).strip())
    host = subprocess.check_output(["rustc", "+" + TOOLCHAIN, "-vV"], text=True)
    target = next(line.split(": ", 1)[1] for line in host.splitlines() if line.startswith("host: "))
    symbolizer = sysroot / "lib" / "rustlib" / target / "bin" / ("llvm-symbolizer.exe" if os.name == "nt" else "llvm-symbolizer")
    candidates = [symbolizer, shutil.which("llvm-symbolizer"), "/opt/homebrew/opt/llvm/bin/llvm-symbolizer", "/usr/local/opt/llvm/bin/llvm-symbolizer"]
    if "ASAN_SYMBOLIZER_PATH" not in env:
        for candidate in candidates:
            if candidate and Path(candidate).is_file() and os.access(candidate, os.X_OK):
                env["ASAN_SYMBOLIZER_PATH"] = str(candidate)
                break
    return env


def check_runtime(env):
    with tempfile.TemporaryDirectory(prefix="coppice-asan-") as directory:
        source = Path(directory) / "probe.rs"
        binary = Path(directory) / "probe"
        source.write_text('fn main(){let mut b=vec![0u8;32];unsafe{*b.as_mut_ptr().add(std::hint::black_box(33))=1;}std::hint::black_box(b);}')
        host = subprocess.check_output(["rustc", "+" + TOOLCHAIN, "-vV"], text=True)
        target = next(line.split(": ", 1)[1] for line in host.splitlines() if line.startswith("host: "))
        subprocess.run(["rustc", "+" + TOOLCHAIN, "-Zsanitizer=address", "-g", "--target", target, str(source), "-o", str(binary)], check=True)
        result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10, env=env)
        if result.returncode == 0 or "ERROR: AddressSanitizer: heap-buffer-overflow" not in result.stderr:
            raise SystemExit("ASan runtime did not detect the deliberate probe overflow; refusing to fuzz without working instrumentation")
        if env.get("ASAN_SYMBOLIZER_PATH") and "probe.rs" not in result.stderr:
            raise SystemExit("ASan detected the probe overflow but did not symbolize its source; check ASAN_SYMBOLIZER_PATH")
        if env.get("ASAN_SYMBOLIZER_PATH"):
            print("ASan source symbolization verified with LLVM tools", flush=True)
        print("ASan runtime started and detected the deliberate heap overflow", flush=True)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", nargs="?", choices=["decode", "stateful"], default="decode")
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--runs", type=int)
    parser.add_argument("--check", action="store_true", help="validate sanitizer startup and error detection only")
    args = parser.parse_args()
    env = runtime_environment()
    check_runtime(env)
    if args.check:
        return
    if args.target == "stateful":
        import json
        corpus = ROOT / "fuzz" / "corpus" / "stateful"
        corpus.mkdir(parents=True, exist_ok=True)
        for i, schedule in enumerate(json.loads((ROOT / "fuzz" / "seeds" / "stateful.json").read_text())):
            (corpus / ("seed-" + str(i))).write_bytes(bytes(value for action in schedule for value in action))
    command = ["cargo", "+" + TOOLCHAIN, "fuzz", "run", "--sanitizer", "address", args.target, "--", "-max_total_time=" + str(args.seconds), "-max_len=65536", "-timeout=10", "-print_final_stats=1"]
    if args.runs is not None:
        command.append("-runs=" + str(args.runs))
    raise SystemExit(subprocess.call(command, cwd=ROOT, env=env))

if __name__ == "__main__":
    main()
