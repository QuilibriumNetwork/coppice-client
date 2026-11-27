# Cross-backend primitive fixtures

The two `.bin` files use the spec's NTRU-HPS-2048-677 and Falcon-padded-512
submission formats. Their secret keys are deliberately public test data.

`legacy-suite.bin`: generated with pqcrypto-ntru 0.5.8 / pqcrypto-falcon 0.4.1.
`liboqs-suite.bin`: generated with pinned liboqs 0.16.0 and independently verified
using the former backend during migration.

Each file contains eight u32 big-endian length-prefixed byte strings: message,
signing public key, signing private key, signature, KEM public key, KEM private
key, ciphertext, and expected shared secret. See
[backend provenance](../../docs/crypto-backend.md) for verification details.
These test raw primitive compatibility, not a standardized Coppice wire format.
