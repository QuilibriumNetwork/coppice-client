#ifndef COPPICE_MOBILE_H
#define COPPICE_MOBILE_H
#include "coppice_keystore.h"
#ifdef __cplusplus
extern "C" {
#endif
/* All calls block: invoke off the UI thread. One private worker per handle.
 * Callbacks may run on that worker. Release may run on any thread. Do not
 * reenter any engine API from a callback, even indirectly on another thread.
 * Transport MUST enforce a finite deadline and authenticate the configured peer.
 * Never attach accounts, cookies, bearer tokens or tracing identity to delivery.
 * Returned private setup bytes belong only on independently authenticated E2EE
 * enrollment channels. Ratchet snapshots/keys never cross this ABI.
 */
typedef struct CoppiceTransportCallbacks {
    void *context;
    /* kind 0: opaque delivery RPC, route[32] = independently pinned server ID.
     * kind 1: sealed governance RPC, route[32] = authenticated owner contact.
     * kind 2: several independent kind 0 RPCs, only if the endpoint's configuration has
     * "together":true. Each has its length before it, 4 bytes big endian. Send them at the
     * same time and answer in the same way and order, with the length 0xffffffff alone for
     * one that failed.
     * Return 1 and set length <= capacity; otherwise return -1.
     * All pointers are borrowed only for the synchronous callback.
     */
    int32_t (*exchange)(void *, uint32_t, const uint8_t *, const uint8_t *, size_t,
                        uint8_t *, size_t, size_t *);
    void (*release)(void *);
} CoppiceTransportCallbacks;
/* Independent application approval on the owner's worker. JSON contains the
 * complete proposal, not permission to approve it. Verify authenticated account
 * bindings and stored user consent. Inventory fields are proposals; the engine
 * performs its cryptographic validation after this callback allows the decision.
 * Return 1 to allow, 0 to deny, -1 on unavailable policy. No default approval.
 * Do not wait for UI or reenter any public SDK API from this callback.
 */
typedef struct CoppiceApprovalCallbacks {
    void *context;
    int32_t (*authorize)(void *, const uint8_t *, size_t);
    void (*release)(void *);
} CoppiceApprovalCallbacks;
typedef struct CoppiceResponse {
    int32_t status;
    uint8_t *data;
    size_t length;
} CoppiceResponse;
/* Maximum request: 4 MiB JSON. Maximum response: 8 MiB. Eight handles, two queued
 * calls per handle. IDs never repeat. status: 0 success; 1 operation/input error;
 * 2 closed; 3 busy; 4 worker failure; 5 forbidden reentry. Error text is sanitized.
 * On a valid open invocation BOTH contexts are consumed, even on failure. Only
 * null callback-table/output-handle pointers leave ownership with the caller.
 * Tables must contain valid, nonnull functions and must never be reused.
 */
CoppiceResponse coppice_mobile_open(const uint8_t *, size_t,
    const CoppiceKeyStoreCallbacks *, const CoppiceTransportCallbacks *, uint64_t *);
/* Owner handles use a separate namespace/database and the common call/close/free
 * functions. Both contexts are consumed under the same open ownership contract.
 * Optional client configuration local_owner references an open owner handle;
 * Rust validates group/anchor/route and forwards sealed RPC internally. Do not
 * implement a local client->owner hop by reentering from a transport callback.
 */
CoppiceResponse coppice_mobile_owner_open(const uint8_t *, size_t,
    const CoppiceKeyStoreCallbacks *, const CoppiceApprovalCallbacks *, uint64_t *);
/* Recipient-bound setup has one consumed key context and uses common call/close.
 * Authenticate the group/owner pin independently before create. Accept grants no
 * membership or history. Retire only after the fresh endpoint is durably created.
 */
CoppiceResponse coppice_mobile_bootstrap_open(const uint8_t *, size_t,
    const CoppiceKeyStoreCallbacks *, uint64_t *);
/* Application-device credentials and revision pins stay in protected storage.
 * Create uses a 64-byte BIP39 seed; existing never generates a replacement key.
 * Consumes one key context and shares call/close with the other handle types.
 */
CoppiceResponse coppice_mobile_account_open(const uint8_t *, size_t,
    const CoppiceKeyStoreCallbacks *, uint64_t *);
/* Sign an exact application request body on an account handle's worker. Metadata
 * JSON {statement,method,target,timestamp} is limited to 4 MiB; raw body to 8 MiB.
 * The body may be empty (NULL is then allowed); metadata may not. Both ranges are
 * borrowed for the call. The protected pin/device checks are identical to the
 * JSON request command. No caller-supplied body hash is accepted.
 */
CoppiceResponse coppice_mobile_account_request(uint64_t,
    const uint8_t *metadata, size_t metadata_length, const uint8_t *body, size_t body_length);
/* Stateless public identity derivation/checks; no key context or handle. Same
 * input/response/free contract. Verification checks independently supplied pins,
 * but does not consume proof nonces or establish that discovery is current.
 */
CoppiceResponse coppice_mobile_identity(const uint8_t *, size_t);
/* Independently witnessed opaque application records. Key-context ownership,
 * call/close/free and worker limits match account_open. No network callbacks.
 * Context is authenticated local configuration; stale/missing data fails closed. */
CoppiceResponse coppice_mobile_records_open(const uint8_t *, size_t,
    const CoppiceKeyStoreCallbacks *, uint64_t *);
CoppiceResponse coppice_mobile_call(uint64_t, const uint8_t *, size_t);
/* Owner handles only. Sealed binary governance or mailbox RPC, 1..8 MiB.
 * The success response contains sealed bytes. Local JSON commands are rejected. */
CoppiceResponse coppice_mobile_owner_rpc(uint64_t, const uint8_t *, size_t);
CoppiceResponse coppice_mobile_close(uint64_t);
void coppice_mobile_free(uint8_t *, size_t);
#ifdef __cplusplus
}
#endif
#endif
