#ifndef COPPICE_KEYSTORE_H
#define COPPICE_KEYSTORE_H
#include <stdint.h>
#include <stddef.h>
/* Pointers are borrowed for the synchronous call only. No callback may unwind.
 * Read: 1 found, 0 absent, -1 error. Found data is version[32] || secret[0..4096].
 * CAS/delete: 1 committed, 0 mismatch, -1 error (possibly committed; reload).
 * A null expected version means absence. Release owns/destroys context once.
 * Implementations MUST retire superseded keys before successful completion.
 */
typedef struct CoppiceKeyStoreCallbacks {
    void *context;
    int32_t (*read)(void *, const uint8_t *, size_t, uint8_t *, size_t, size_t *);
    int32_t (*compare_exchange)(void *, const uint8_t *, size_t, const uint8_t *, const uint8_t *, size_t);
    int32_t (*delete_value)(void *, const uint8_t *, size_t, const uint8_t *);
    void (*release)(void *);
} CoppiceKeyStoreCallbacks;
#endif
