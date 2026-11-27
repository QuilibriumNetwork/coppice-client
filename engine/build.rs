use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=vendor/liboqs");
    println!("cargo:rerun-if-changed=native/bridge.c");
    println!("cargo:rerun-if-changed=native/seeded_falcon.c");
    println!("cargo:rerun-if-changed=native/keychain.m");
    if env::var_os("CARGO_FEATURE_APPLE_KEYCHAIN").is_some()
        && matches!(
            env::var("CARGO_CFG_TARGET_OS").as_deref(),
            Ok("macos" | "ios")
        )
    {
        cc::Build::new()
            .file("native/keychain.m")
            .flag("-fobjc-arc")
            .std("c11")
            .warnings(true)
            .compile("coppice_keychain");
        println!("cargo:rustc-link-lib=framework=Security");
        println!("cargo:rustc-link-lib=framework=CoreFoundation");
        println!("cargo:rustc-link-lib=framework=LocalAuthentication");
        println!("cargo:rustc-link-lib=framework=Foundation");
    }
    // CMake discards command-line -D settings when a cached compiler changes
    // (for example Xcode versus a standalone Cargo build), briefly reconfiguring
    // liboqs with its full algorithm defaults. This checkout intentionally contains
    // only the pinned subset. Discard only our generated configure cache before
    // configuring; every invocation must apply the exact algorithm allowlist.
    let build =
        std::path::PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR")).join("build");
    for path in [build.join("CMakeCache.txt"), build.join("CMakeFiles")] {
        if path.is_dir() {
            fs::remove_dir_all(&path).expect("remove generated CMake configuration");
        } else if path.exists() {
            fs::remove_file(&path).expect("remove generated CMake cache");
        }
    }
    let dst = cmake::Config::new("vendor/liboqs")
        .profile("Release")
        .define("OQS_BUILD_ONLY_LIB", "ON")
        .define("BUILD_SHARED_LIBS", "OFF")
        .define("OQS_USE_OPENSSL", "OFF")
        .define("OQS_DIST_BUILD", "ON")
        .define(
            "OQS_MINIMAL_BUILD",
            "KEM_ntru_hps2048677;SIG_falcon_padded_512",
        )
        .define("CMAKE_INSTALL_LIBDIR", "lib")
        .build();

    // Guard the generated configuration, including optimized variants. No alternative
    // public-key algorithm may become enabled through a change to upstream defaults.
    let config = fs::read_to_string(dst.join("include/oqs/oqsconfig.h"))
        .expect("liboqs generated configuration missing");
    for line in config.lines().map(str::trim) {
        if let Some(value) = line.strip_prefix("#define OQS_ENABLE_") {
            let name = value.split_whitespace().next().unwrap_or_default();
            if name.starts_with("KEM_") || name.starts_with("SIG_") {
                assert!(
                    name == "KEM_NTRU"
                        || name == "SIG_FALCON"
                        || name == "KEM_ntru_hps2048677"
                        || name.starts_with("KEM_ntru_hps2048677_")
                        || name == "SIG_falcon_padded_512"
                        || name.starts_with("SIG_falcon_padded_512_"),
                    "unexpected enabled liboqs algorithm: {name}"
                );
            }
        }
    }
    cc::Build::new()
        .file("native/bridge.c")
        .file("native/seeded_falcon.c")
        .include(dst.join("include"))
        .include(dst.join("build/include"))
        .include("vendor/liboqs/src/common/pqclean_shims")
        .include("vendor/liboqs/src/sig/falcon/pqclean_falcon-padded-512_clean")
        .std("c11")
        .warnings(true)
        .compile("coppice_crypto_bridge");
    println!(
        "cargo:rustc-link-search=native={}",
        dst.join("lib").display()
    );
    println!("cargo:rustc-link-lib=static=oqs");
    if env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
        println!("cargo:rustc-link-lib=m");
        // Android's bionic libc supplies pthread; the NDK has no libpthread.
        if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("android") {
            println!("cargo:rustc-link-lib=pthread");
        }
    }
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rustc-link-lib=bcrypt");
        println!("cargo:rustc-link-lib=advapi32");
    }
}
