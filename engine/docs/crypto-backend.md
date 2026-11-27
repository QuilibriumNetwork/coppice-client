# Exact-suite crypto backend

Coppice retains the spec's algorithm choices:

| Operation | Algorithm | Public / private / output sizes |
|---|---|---|
| Receiving tickets and enrollment | NTRU-HPS-2048-677, round-3 submission format | 930 / 1234 / 930-byte ciphertext; 32-byte shared secret |
| Individual signatures and finality | Falcon-padded-512, submission format | 897 / 1281 / 666-byte signature |
| Hash and KDF | SHAKE256 | Existing domain-separated transcripts |
| AEAD | ChaCha20-Poly1305 | 32-byte key; 12-byte nonce; 16-byte tag |

The suite remains
`COPPICE4_NTRUHPS2048677_FALCON512_PADDED_SHAKE256_CHACHA20POLY1305`.
The backend change preserves the keys, records, and protocol API. It does not
select algorithms because of NIST standardization, add a classical hybrid, or
replace Falcon submission semantics with draft FN-DSA semantics.

## Source and build

Native implementation: [Open Quantum Safe liboqs 0.16.0](https://github.com/open-quantum-safe/liboqs/releases/tag/0.16.0),
commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`.

`vendor/liboqs` holds 230 unmodified upstream files: the two selected algorithm
implementations (portable and upstream optimized variants), common support,
licenses, and original CMake configuration. Other public-key implementations
are omitted. `SOURCE.json` records every file's SHA-256 and upstream commit.
`tools/vendor_liboqs.py --check` rejects missing, modified, or additional files.
No source download occurs during a Cargo build.

`build.rs` uses upstream CMake with:

```text
OQS_MINIMAL_BUILD=KEM_ntru_hps2048677;SIG_falcon_padded_512
OQS_BUILD_ONLY_LIB=ON
BUILD_SHARED_LIBS=OFF
OQS_USE_OPENSSL=OFF
OQS_DIST_BUILD=ON
```

The build requires CMake 3.15+, a C compiler, and Make or Ninja. Cargo's `cmake`
crate passes the platform toolchain through to CMake. Tests here run on macOS
ARM64; other targets require their own qualification. Upstream runtime CPU
dispatch chooses between implementations of the same algorithms. It never selects
another KEM, signature scheme, or weaker protocol profile.

After configuration, the build script checks the enabled algorithm macros.
`native/bridge.c` statically asserts all seven key/ciphertext/shared-secret/signature
sizes and exports only the fixed operations used by the Rust module. Initialization
also checks that liboqs enables exactly one KEM and one signature scheme, with the
required names. Unavailable or unexpected algorithms fail closed.

The Rust FFI boundary in `src/crypto/oqs.rs` checks all input lengths before C calls,
allocates exact-size buffers, checks return codes/signature length, and initializes
liboqs once. Secret outputs go directly into `Secret` allocations, which zeroize
on drop. Native key generation or OS-randomness failure is fatal rather than an
algorithm fallback. OpenSSL is disabled; liboqs uses its system random source.
The protocol's existing Rust OS-randomness and symmetric primitive providers remain.

## Compatibility evidence

`tests/fixtures/legacy-suite.bin` was generated with `pqcrypto-ntru` 0.5.8 and
`pqcrypto-falcon` 0.4.1 before removing those dependencies.
`tests/fixtures/liboqs-suite.bin` was generated with the new liboqs backend.
Each contains eight consecutive u32-length-prefixed byte strings:

1. Raw backend test message.
2. Falcon public key.
3. Falcon private key.
4. Padded Falcon signature over that message.
5. NTRU public key.
6. NTRU private key.
7. NTRU ciphertext.
8. Expected shared secret.

These are deliberately public, disposable fixture keys. They are not user keys
or full Coppice interoperability vectors. During migration, a separately built
verifier using the previous backend verified the new backend's signature and
recovered its KEM shared secret from the second fixture. Permanent Rust tests
verify both fixtures, import their private keys, and create fresh signatures and
encapsulations. Additional tests reject bad lengths, invalid signing keys,
malformed signatures, and altered ciphertexts. The previous `pqcrypto` crates
are absent from Cargo.toml and Cargo.lock.

## Updates and support boundaries

Verify the checked-in source before and after backend changes:

```sh
python3 tools/vendor_liboqs.py --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo run --locked --example chat
```

For an upstream update, first review the release and exact-format compatibility.
Update `VERSION`/`COMMIT` in `tools/vendor_liboqs.py`, then copy from a checkout at
that exact commit into an empty vendor destination. The script compares every
copied file against its Git object before writing the source manifest. Preserve
all upstream licenses, update this document, and rerun both frozen fixtures and
the complete protocol tests. Never change algorithm selection, suite labels,
format sizes, or protocol vectors merely to make a backend upgrade pass.

liboqs is maintained as a project. Its [NTRU](https://openquantumsafe.org/liboqs/algorithms/kem/ntru.html)
and [Falcon](https://openquantumsafe.org/liboqs/algorithms/sig/falcon.html) variants
are Tier 3 community support, and Falcon's algorithm-specific maintenance status
is listed as TBD upstream. Replacing abandoned Rust wrappers does not imply an
audit, uniform maintenance commitments across algorithms, physical secret erasure,
or proof of Coppice's composition. The original research boundaries still apply.
