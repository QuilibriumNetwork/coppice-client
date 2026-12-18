/* Coppice's small ABI bridge to the maintained liboqs public API.
 * This file contains no cryptographic algorithm implementation. */
#include <oqs/oqs.h>
#include <oqs/sha3.h>
#include <string.h>

_Static_assert(OQS_KEM_ntru_hps2048677_length_public_key == 930, "NTRU public encoding changed");
_Static_assert(OQS_KEM_ntru_hps2048677_length_secret_key == 1234, "NTRU private encoding changed");
_Static_assert(OQS_KEM_ntru_hps2048677_length_ciphertext == 930, "NTRU ciphertext encoding changed");
_Static_assert(OQS_KEM_ntru_hps2048677_length_shared_secret == 32, "NTRU shared-secret size changed");
_Static_assert(OQS_SIG_falcon_padded_512_length_public_key == 897, "Falcon public encoding changed");
_Static_assert(OQS_SIG_falcon_padded_512_length_secret_key == 1281, "Falcon private encoding changed");
_Static_assert(OQS_SIG_falcon_padded_512_length_signature == 666, "padded Falcon encoding changed");

int coppice_crypto_init(void) {
    static const uint8_t expected_empty_sha3_256[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
        0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a,
    };
    OQS_init();
    /* Eagerly initialize liboqs's lazy XKCP SHA-3/SHAKE dispatch tables while
     * serialized under Rust's OnceLock, preventing concurrent first-use races
     * on platforms without pthread_once or with AVX-512 callback promotion. */
    uint8_t sha3_out[32] = {0};
    uint8_t shake_out[32] = {0};
    OQS_SHA3_sha3_256(sha3_out, sha3_out, 0);
    OQS_SHA3_shake256(shake_out, sizeof(shake_out), shake_out, 0);
    if (memcmp(sha3_out, expected_empty_sha3_256, sizeof(sha3_out)) != 0) {
        return -1;
    }
    size_t kems = 0, signatures = 0;
    for (int i = 0; i < OQS_KEM_alg_count(); i++) {
        kems += OQS_KEM_alg_is_enabled(OQS_KEM_alg_identifier((size_t)i)) != 0;
    }
    for (int i = 0; i < OQS_SIG_alg_count(); i++) {
        signatures += OQS_SIG_alg_is_enabled(OQS_SIG_alg_identifier((size_t)i)) != 0;
    }
    return kems == 1 && signatures == 1
        && OQS_KEM_alg_is_enabled(OQS_KEM_alg_ntru_hps2048677)
        && OQS_SIG_alg_is_enabled(OQS_SIG_alg_falcon_padded_512) ? 0 : -1;
}
int coppice_ntru_keypair(uint8_t *pk, uint8_t *sk) {
    return OQS_KEM_ntru_hps2048677_keypair(pk, sk);
}
int coppice_ntru_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return OQS_KEM_ntru_hps2048677_encaps(ct, ss, pk);
}
int coppice_ntru_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return OQS_KEM_ntru_hps2048677_decaps(ss, ct, sk);
}
int coppice_falcon_keypair(uint8_t *pk, uint8_t *sk) {
    return OQS_SIG_falcon_padded_512_keypair(pk, sk);
}
int coppice_falcon_sign(uint8_t *sig, size_t *len, const uint8_t *message, size_t message_len, const uint8_t *sk) {
    return OQS_SIG_falcon_padded_512_sign(sig, len, message, message_len, sk);
}
int coppice_falcon_verify(const uint8_t *message, size_t message_len, const uint8_t *sig, size_t sig_len, const uint8_t *pk) {
    return OQS_SIG_falcon_padded_512_verify(message, message_len, sig, sig_len, pk);
}
