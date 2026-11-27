#include "coppice_mobile.h"
#include "coppice_android_keystore.h"
#include <jni.h>
#include <stdlib.h>
#include <string.h>

#define INPUT_MAX (4u * 1024u * 1024u)
#define BODY_MAX (8u * 1024u * 1024u)
#define OUTPUT_MAX (8u * 1024u * 1024u)
typedef struct { JavaVM *vm; jobject value; jmethodID exchange; } Transport;
static int failed(JNIEnv *env) {
    if (!(*env)->ExceptionCheck(env)) return 0;
    (*env)->ExceptionClear(env); return 1;
}
static void erase(void *data, size_t length) {
    volatile unsigned char *p = data;
    while (length--) *p++ = 0;
}
static void fail(JNIEnv *env, int32_t status, const char *code) {
    jclass cls = (*env)->FindClass(env, "org/coppice/client/CoppiceFailure");
    if (!cls) return;
    jmethodID init = (*env)->GetMethodID(env, cls, "<init>", "(ILjava/lang/String;)V");
    if (!init) return;
    jstring message = (*env)->NewStringUTF(env, code);
    if (!message) return;
    jobject exception = (*env)->NewObject(env, cls, init, (jint)status, message);
    if (exception) (*env)->Throw(env, exception);
}
static int checked(JNIEnv *env, CoppiceResponse result) {
    if (result.status == 0) return 1;
    char code[128] = "native_error";
    /* Only Rust's small, sanitized error code is exposed as an exception. */
    if (result.data && result.length >= 12 && result.length < sizeof(code) &&
        memcmp(result.data, "{\"error\":\"", 10) == 0 &&
        memcmp(result.data + result.length - 2, "\"}", 2) == 0) {
        size_t n = result.length - 12;
        memcpy(code, result.data + 10, n); code[n] = 0;
    }
    fail(env, result.status, code); return 0;
}
static JNIEnv *enter(Transport *t, int *attached) {
    JNIEnv *env = NULL; *attached = 0;
    jint status = (*t->vm)->GetEnv(t->vm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
#ifdef __ANDROID__
        if ((*t->vm)->AttachCurrentThread(t->vm, &env, NULL) != JNI_OK) return NULL;
#else
        if ((*t->vm)->AttachCurrentThread(t->vm, (void **)&env, NULL) != JNI_OK) return NULL;
#endif
        *attached = 1;
    } else if (status != JNI_OK) return NULL;
    if ((*env)->PushLocalFrame(env, 16) != 0) {
        failed(env); if (*attached) (*t->vm)->DetachCurrentThread(t->vm); return NULL;
    }
    return env;
}
static void leave(Transport *t, JNIEnv *env, int attached) {
    failed(env); (*env)->PopLocalFrame(env, NULL);
    if (attached) (*t->vm)->DetachCurrentThread(t->vm);
}
static int32_t exchange(void *ctx, uint32_t kind, const uint8_t *route,
    const uint8_t *request, size_t length, uint8_t *out, size_t capacity, size_t *written) {
    if (!ctx || kind > 1 || length > OUTPUT_MAX || capacity > OUTPUT_MAX) return -1;
    Transport *t = ctx; int attached; JNIEnv *env = enter(t, &attached);
    if (!env) return -1;
    int32_t status = -1;
    jbyteArray r = (*env)->NewByteArray(env, 32);
    if (failed(env) || !r) goto done;
    jbyteArray bytes = (*env)->NewByteArray(env, (jsize)length);
    if (failed(env) || !r || !bytes) goto done;
    (*env)->SetByteArrayRegion(env, r, 0, 32, (const jbyte *)route);
    (*env)->SetByteArrayRegion(env, bytes, 0, (jsize)length, (const jbyte *)request);
    if (failed(env)) goto done;
    jbyteArray response = (*env)->CallObjectMethod(env, t->value, t->exchange, (jint)kind, r, bytes);
    if (failed(env) || !response) goto done;
    jsize size = (*env)->GetArrayLength(env, response);
    if (failed(env) || size < 0 || (size_t)size > capacity) goto done;
    (*env)->GetByteArrayRegion(env, response, 0, size, (jbyte *)out);
    if (failed(env)) goto done;
    *written = (size_t)size; status = 1;
done:
    leave(t, env, attached); return status;
}
static void release_transport(void *ctx) {
    Transport *t = ctx; if (!t) return;
    int attached; JNIEnv *env = enter(t, &attached);
    if (env) { (*env)->DeleteGlobalRef(env, t->value); leave(t, env, attached); }
    free(t);
}
static int transport_new(JNIEnv *env, jobject value, CoppiceTransportCallbacks *out) {
    Transport *t = calloc(1, sizeof(*t)); if (!t) return 0;
    jclass cls = NULL;
    if ((*env)->GetJavaVM(env, &t->vm) != JNI_OK) goto error;
    t->value = (*env)->NewGlobalRef(env, value);
    if (failed(env) || !t->value) goto error;
    cls = (*env)->GetObjectClass(env, value);
    if (failed(env) || !cls) goto error;
    t->exchange = (*env)->GetMethodID(env, cls, "exchange", "(I[B[B)[B");
    if (failed(env) || !t->exchange) goto error;
    (*env)->DeleteLocalRef(env, cls);
    *out = (CoppiceTransportCallbacks){t, exchange, release_transport}; return 1;
error:
    failed(env); if (cls) (*env)->DeleteLocalRef(env, cls);
    if (t->value) (*env)->DeleteGlobalRef(env, t->value);
    free(t); return 0;
}
static int32_t authorize(void *ctx, const uint8_t *decision, size_t length) {
    if (!ctx || !decision || length > INPUT_MAX) return -1;
    Transport *t = ctx; int attached; JNIEnv *env = enter(t, &attached);
    if (!env) return -1;
    int32_t status = -1;
    jbyteArray bytes = (*env)->NewByteArray(env, (jsize)length);
    if (failed(env) || !bytes) goto done;
    (*env)->SetByteArrayRegion(env, bytes, 0, (jsize)length, (const jbyte *)decision);
    if (failed(env)) goto done;
    jboolean allowed = (*env)->CallBooleanMethod(env, t->value, t->exchange, bytes);
    if (failed(env)) goto done;
    status = allowed == JNI_TRUE ? 1 : 0;
done:
    if (bytes) {
        jbyte zero[512] = {0};
        for (size_t offset = 0; offset < length; offset += sizeof(zero)) {
            size_t count = length - offset < sizeof(zero) ? length - offset : sizeof(zero);
            (*env)->SetByteArrayRegion(env, bytes, (jsize)offset, (jsize)count, zero);
            if (failed(env)) { status = -1; break; }
        }
    }
    leave(t, env, attached); return status;
}
static int approval_new(JNIEnv *env, jobject value, CoppiceApprovalCallbacks *out) {
    Transport *t = calloc(1, sizeof(*t)); if (!t) return 0;
    jclass cls = NULL;
    if ((*env)->GetJavaVM(env, &t->vm) != JNI_OK) goto error;
    t->value = (*env)->NewGlobalRef(env, value);
    if (failed(env) || !t->value) goto error;
    cls = (*env)->GetObjectClass(env, value);
    if (failed(env) || !cls) goto error;
    t->exchange = (*env)->GetMethodID(env, cls, "authorize", "([B)Z");
    if (failed(env) || !t->exchange) goto error;
    (*env)->DeleteLocalRef(env, cls);
    *out = (CoppiceApprovalCallbacks){t, authorize, release_transport}; return 1;
error:
    failed(env); if (cls) (*env)->DeleteLocalRef(env, cls);
    if (t->value) (*env)->DeleteGlobalRef(env, t->value);
    free(t); return 0;
}
static uint8_t *copy_bytes(JNIEnv *env, jbyteArray input, size_t *length, size_t limit, int allow_empty) {
    if (!input) { fail(env, 1, "malformed"); return NULL; }
    jsize size = (*env)->GetArrayLength(env, input);
    if (size < 0 || (!allow_empty && size == 0) || (size_t)size > limit) { fail(env, 1, "limit"); return NULL; }
    uint8_t *copy = malloc(size ? (size_t)size : 1);
    if (!copy) { fail(env, 3, "busy"); return NULL; }
    (*env)->GetByteArrayRegion(env, input, 0, size, (jbyte *)copy);
    if ((*env)->ExceptionCheck(env)) { erase(copy, (size_t)size); free(copy); return NULL; }
    *length = (size_t)size; return copy;
}
static uint8_t *copy_input(JNIEnv *env, jbyteArray input, size_t *length) {
    return copy_bytes(env, input, length, INPUT_MAX, 0);
}
JNIEXPORT jlong JNICALL Java_org_coppice_client_CoppiceNative_open(JNIEnv *env, jobject self,
    jbyteArray configuration, jobject provider, jobject transport) {
    (void)self; size_t length = 0; uint8_t *bytes = copy_input(env, configuration, &length);
    if (!bytes) return 0;
    CoppiceKeyStoreCallbacks keys; CoppiceTransportCallbacks host;
    if (!provider || !transport || coppice_android_keystore_new(env, provider, &keys) != 1) {
        erase(bytes, length); free(bytes); fail(env, 1, "invalid_key_provider"); return 0;
    }
    if (!transport_new(env, transport, &host)) {
        keys.release(keys.context); erase(bytes, length); free(bytes); fail(env, 1, "invalid_transport"); return 0;
    }
    uint64_t handle = 0;
    CoppiceResponse result = coppice_mobile_open(bytes, length, &keys, &host, &handle);
    erase(bytes, length); free(bytes);
    int success = checked(env, result); coppice_mobile_free(result.data, result.length);
    return success ? (jlong)handle : 0;
}
static jbyteArray call_handle(JNIEnv *env, jlong handle, jbyteArray command, int sealed) {
    size_t length = 0;
    uint8_t *bytes = copy_bytes(env, command, &length, sealed ? OUTPUT_MAX : INPUT_MAX, 0);
    if (!bytes) return NULL;
    CoppiceResponse result = sealed ? coppice_mobile_owner_rpc((uint64_t)handle, bytes, length)
                                   : coppice_mobile_call((uint64_t)handle, bytes, length);
    erase(bytes, length); free(bytes);
    jbyteArray response = NULL;
    if (checked(env, result)) {
        response = (*env)->NewByteArray(env, (jsize)result.length);
        if (response) (*env)->SetByteArrayRegion(env, response, 0, (jsize)result.length, (const jbyte *)result.data);
    }
    coppice_mobile_free(result.data, result.length); return response;
}
JNIEXPORT jbyteArray JNICALL Java_org_coppice_client_CoppiceNative_call(JNIEnv *env, jobject self,
    jlong handle, jbyteArray command) {
    (void)self; return call_handle(env, handle, command, 0);
}
JNIEXPORT jbyteArray JNICALL Java_org_coppice_client_CoppiceNative_ownerRpc(JNIEnv *env, jobject self,
    jlong handle, jbyteArray frame) {
    (void)self; return call_handle(env, handle, frame, 1);
}
JNIEXPORT jlong JNICALL Java_org_coppice_client_CoppiceNative_openOwner(JNIEnv *env, jobject self,
    jbyteArray configuration, jobject provider, jobject policy) {
    (void)self; size_t length = 0; uint8_t *bytes = copy_input(env, configuration, &length);
    if (!bytes) return 0;
    CoppiceKeyStoreCallbacks keys; CoppiceApprovalCallbacks approval;
    if (!provider || !policy || coppice_android_keystore_new(env, provider, &keys) != 1) {
        erase(bytes, length); free(bytes); fail(env, 1, "invalid_key_provider"); return 0;
    }
    if (!approval_new(env, policy, &approval)) {
        keys.release(keys.context); erase(bytes, length); free(bytes); fail(env, 1, "invalid_approval_policy"); return 0;
    }
    uint64_t handle = 0;
    CoppiceResponse result = coppice_mobile_owner_open(bytes, length, &keys, &approval, &handle);
    erase(bytes, length); free(bytes);
    int success = checked(env, result); coppice_mobile_free(result.data, result.length);
    return success ? (jlong)handle : 0;
}
JNIEXPORT void JNICALL Java_org_coppice_client_CoppiceNative_close(JNIEnv *env, jobject self, jlong handle) {
    (void)self; CoppiceResponse result = coppice_mobile_close((uint64_t)handle);
    checked(env, result); coppice_mobile_free(result.data, result.length);
}
JNIEXPORT jlong JNICALL Java_org_coppice_client_CoppiceNative_openBootstrap(JNIEnv *env, jobject self,
    jbyteArray configuration, jobject provider) {
    (void)self; size_t length = 0; uint8_t *bytes = copy_input(env, configuration, &length);
    if (!bytes) return 0;
    CoppiceKeyStoreCallbacks keys;
    if (!provider || coppice_android_keystore_new(env, provider, &keys) != 1) {
        erase(bytes, length); free(bytes); fail(env, 1, "invalid_key_provider"); return 0;
    }
    uint64_t handle = 0;
    CoppiceResponse result = coppice_mobile_bootstrap_open(bytes, length, &keys, &handle);
    erase(bytes, length); free(bytes);
    int success = checked(env, result); coppice_mobile_free(result.data, result.length);
    return success ? (jlong)handle : 0;
}
JNIEXPORT jlong JNICALL Java_org_coppice_client_CoppiceNative_openAccount(JNIEnv *env, jobject self,
    jbyteArray configuration, jobject provider) {
    (void)self; size_t length = 0; uint8_t *bytes = copy_input(env, configuration, &length);
    if (!bytes) return 0;
    CoppiceKeyStoreCallbacks keys;
    if (!provider || coppice_android_keystore_new(env, provider, &keys) != 1) {
        erase(bytes, length); free(bytes); fail(env, 1, "invalid_key_provider"); return 0;
    }
    uint64_t handle = 0;
    CoppiceResponse result = coppice_mobile_account_open(bytes, length, &keys, &handle);
    erase(bytes, length); free(bytes);
    int success = checked(env, result); coppice_mobile_free(result.data, result.length);
    return success ? (jlong)handle : 0;
}
JNIEXPORT jbyteArray JNICALL Java_org_coppice_client_CoppiceNative_identity(JNIEnv *env, jobject self,
    jbyteArray command) {
    (void)self; size_t length = 0; uint8_t *bytes = copy_input(env, command, &length);
    if (!bytes) return NULL;
    CoppiceResponse result = coppice_mobile_identity(bytes, length);
    erase(bytes, length); free(bytes);
    jbyteArray response = NULL;
    if (checked(env, result)) {
        response = (*env)->NewByteArray(env, (jsize)result.length);
        if (response) (*env)->SetByteArrayRegion(env, response, 0, (jsize)result.length, (const jbyte *)result.data);
    }
    coppice_mobile_free(result.data, result.length); return response;
}

JNIEXPORT jlong JNICALL Java_org_coppice_client_CoppiceNative_openRecords(JNIEnv *env, jobject self,
    jbyteArray configuration, jobject provider) {
    (void)self; size_t length = 0; uint8_t *bytes = copy_input(env, configuration, &length);
    if (!bytes) return 0;
    CoppiceKeyStoreCallbacks keys;
    if (!provider || coppice_android_keystore_new(env, provider, &keys) != 1) {
        erase(bytes, length); free(bytes); fail(env, 1, "invalid_key_provider"); return 0;
    }
    uint64_t handle = 0;
    CoppiceResponse result = coppice_mobile_records_open(bytes, length, &keys, &handle);
    erase(bytes, length); free(bytes);
    int success = checked(env, result); coppice_mobile_free(result.data, result.length);
    return success ? (jlong)handle : 0;
}
JNIEXPORT jbyteArray JNICALL Java_org_coppice_client_CoppiceNative_accountRequest(JNIEnv *env, jobject self,
    jlong handle, jbyteArray metadata, jbyteArray body) {
    (void)self; size_t metadata_length = 0, body_length = 0;
    uint8_t *meta = copy_input(env, metadata, &metadata_length);
    if (!meta) return NULL;
    uint8_t *bytes = copy_bytes(env, body, &body_length, BODY_MAX, 1);
    if (!bytes) { erase(meta, metadata_length); free(meta); return NULL; }
    CoppiceResponse result = coppice_mobile_account_request((uint64_t)handle, meta, metadata_length, bytes, body_length);
    erase(meta, metadata_length); free(meta); erase(bytes, body_length); free(bytes);
    jbyteArray response = NULL;
    if (checked(env, result)) {
        response = (*env)->NewByteArray(env, (jsize)result.length);
        if (response) (*env)->SetByteArrayRegion(env, response, 0, (jsize)result.length, (const jbyte *)result.data);
    }
    coppice_mobile_free(result.data, result.length); return response;
}
