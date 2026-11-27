#!/usr/bin/env python3
"""Copy the exact-suite subset of pinned liboqs, or verify the offline source manifest.

Usage: python3 tools/vendor_liboqs.py /path/to/liboqs-checkout
       python3 tools/vendor_liboqs.py --check
No network access or crypto-source modifications are performed by this script.
"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

VERSION = "0.16.0"
COMMIT = "5a1a854b0dc9f2141bdc771c555ee60c37950183"
ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "vendor" / "liboqs"
TREES = [
    ".CMake", "src/common",
    "src/kem/ntru/pqclean_ntruhps2048677_clean",
    "src/kem/ntru/pqclean_ntruhps2048677_avx2",
    "src/sig/falcon/pqclean_falcon-padded-512_clean",
    "src/sig/falcon/pqclean_falcon-padded-512_avx2",
    "src/sig/falcon/pqclean_falcon-padded-512_aarch64",
]
FILES = [
    "CMakeLists.txt", "LICENSE.txt", "README.md", "CONFIGURE.md", "ALGORITHMS.md",
    "src/CMakeLists.txt", "src/Config.cmake.in", "src/liboqs.pc.in", "src/oqs.h",
    "src/oqsconfig.h.cmake", "src/kem/kem.c", "src/kem/kem.h",
    "src/sig/sig.c", "src/sig/sig.h", "src/sig_stfl/sig_stfl.c", "src/sig_stfl/sig_stfl.h",
    "src/kem/ntru/CMakeLists.txt", "src/kem/ntru/kem_ntru.h", "src/kem/ntru/kem_ntru_hps2048677.c",
    "src/sig/falcon/CMakeLists.txt", "src/sig/falcon/sig_falcon.h", "src/sig/falcon/sig_falcon_padded_512.c",
    "docs/algorithms/kem/ntru.md", "docs/algorithms/sig/falcon.md",
]

def require(condition, message):
    if not condition:
        raise SystemExit(message)

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    if sys.argv[1:] == ["--check"]:
        manifest = json.loads((DEST / "SOURCE.json").read_text())
        require(manifest["commit"] == COMMIT and manifest["version"] == VERSION, "vendor version/commit mismatch")
        actual = {p.relative_to(DEST).as_posix() for p in DEST.rglob("*") if p.is_file()}
        require(actual == set(manifest["files"]) | {"SOURCE.json"}, "unexpected/missing vendor files")
        for name, expected in manifest["files"].items():
            require(digest(DEST / name) == expected, f"modified vendor source: {name}")
        print(f"Verified {len(manifest['files'])} unmodified liboqs {VERSION} source files")
        return
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    source = Path(sys.argv[1]).resolve()
    revision = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    require(revision == COMMIT, f"expected pinned commit {COMMIT}, got {revision}")
    paths = set(FILES)
    for tree in TREES:
        paths.update(p.relative_to(source).as_posix() for p in (source / tree).rglob("*") if p.is_file())
    # Compare every copied byte with the pinned Git object, including uncommitted source edits.
    for name in sorted(paths):
        content = (source / name).read_bytes()
        original = subprocess.check_output(["git", "-C", str(source), "show", f"{COMMIT}:{name}"])
        require(content == original, f"upstream checkout has edits: {name}")
    if DEST.exists():
        require(not any(DEST.iterdir()), "destination must be empty; never overwrite local vendor changes")
    for name in sorted(paths):
        target = DEST / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source / name, target)
    manifest = {"project": "https://github.com/open-quantum-safe/liboqs", "version": VERSION,
                "commit": COMMIT, "files": {name: digest(DEST / name) for name in sorted(paths)}}
    (DEST / "SOURCE.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Vendored {len(paths)} unmodified files from liboqs {VERSION}")

if __name__ == "__main__":
    main()
