/* SPDX-License-Identifier: MIT
 * Seeded key encoding adapter, following the pinned PQClean Falcon wrapper.
 * Calls the unmodified CLEAN key generator, on every architecture, so identity
 * derivation never depends on CPU dispatch or replaces the process-wide RNG.
 * The caller supplies exactly 48 domain-separated seed bytes. Signing and all
 * live protocol key generation continue using liboqs's operating-system RNG.
 */
#include <oqs/oqs.h>
#include "api.h"
#include "inner.h"

int coppice_falcon_seeded_keypair(uint8_t *pk, uint8_t *sk, const uint8_t *seed) {
    union {
        uint8_t b[FALCON_KEYGEN_TEMP_9];
        uint64_t align_u64;
        fpr align_fpr;
    } tmp;
    int8_t f[512], g[512], F[512];
    uint16_t h[512];
    inner_shake256_context rng;
    size_t u = 1, n;
    int result = -1;
    inner_shake256_init(&rng);
    inner_shake256_inject(&rng, seed, 48);
    inner_shake256_flip(&rng);
    PQCLEAN_FALCONPADDED512_CLEAN_keygen(&rng, f, g, F, NULL, h, 9, tmp.b);
    inner_shake256_ctx_release(&rng);
    sk[0] = 0x59;
    n = PQCLEAN_FALCONPADDED512_CLEAN_trim_i8_encode(sk + u, 1281 - u, f, 9,
        PQCLEAN_FALCONPADDED512_CLEAN_max_fg_bits[9]);
    if (!n) goto done;
    u += n;
    n = PQCLEAN_FALCONPADDED512_CLEAN_trim_i8_encode(sk + u, 1281 - u, g, 9,
        PQCLEAN_FALCONPADDED512_CLEAN_max_fg_bits[9]);
    if (!n) goto done;
    u += n;
    n = PQCLEAN_FALCONPADDED512_CLEAN_trim_i8_encode(sk + u, 1281 - u, F, 9,
        PQCLEAN_FALCONPADDED512_CLEAN_max_FG_bits[9]);
    if (!n || u + n != 1281) goto done;
    pk[0] = 9;
    n = PQCLEAN_FALCONPADDED512_CLEAN_modq_encode(pk + 1, 896, h, 9);
    if (n == 896) result = 0;
done:
    OQS_MEM_cleanse(&tmp, sizeof tmp);
    OQS_MEM_cleanse(f, sizeof f);
    OQS_MEM_cleanse(g, sizeof g);
    OQS_MEM_cleanse(F, sizeof F);
    OQS_MEM_cleanse(h, sizeof h);
    if (result != 0) {
        OQS_MEM_cleanse(sk, 1281);
        OQS_MEM_cleanse(pk, 897);
    }
    return result;
}
