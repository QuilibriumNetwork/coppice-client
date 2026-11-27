#include "coppice_android_keystore.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    JavaVM *vm;
    jobject provider;
    jclass string_class;
    jmethodID string_utf8;
    jmethodID read;
    jmethodID exchange;
    jmethodID delete_value;
} Context;

static int failed(JNIEnv *env) {
    if (!(*env)->ExceptionCheck(env)) return 0;
    (*env)->ExceptionClear(env);
    return 1;
}
static JNIEnv *enter(Context *c, int *attached) {
    JNIEnv *env = NULL;
    *attached = 0;
    jint status = (*c->vm)->GetEnv(c->vm, (void **)&env, JNI_VERSION_1_6);
    if (status == JNI_EDETACHED) {
#ifdef __ANDROID__
        if ((*c->vm)->AttachCurrentThread(c->vm, &env, NULL) != JNI_OK) return NULL;
#else
        if ((*c->vm)->AttachCurrentThread(c->vm, (void **)&env, NULL) != JNI_OK) return NULL;
#endif
        *attached = 1;
    } else if (status != JNI_OK) return NULL;
    if ((*env)->PushLocalFrame(env, 16) != 0) {
        failed(env);
        if (*attached) (*c->vm)->DetachCurrentThread(c->vm);
        return NULL;
    }
    return env;
}
static void leave(Context *c, JNIEnv *env, int attached) {
    failed(env);
    (*env)->PopLocalFrame(env, NULL);
    if (attached) (*c->vm)->DetachCurrentThread(c->vm);
}
static jbyteArray bytes(JNIEnv *env, const uint8_t *p, size_t n) {
    if (n > 4128 || (!p && n)) return NULL;
    jbyteArray value = (*env)->NewByteArray(env, (jsize)n);
    if (failed(env) || !value) return NULL;
    if (n) (*env)->SetByteArrayRegion(env, value, 0, (jsize)n, (const jbyte *)p);
    return failed(env) ? NULL : value;
}
static void erase(JNIEnv *env, jbyteArray value) {
    if (!value) return;
    jsize length = (*env)->GetArrayLength(env, value);
    if (failed(env) || length < 0 || length > 4128) return;
    const jbyte zeros[256] = {0};
    for (jsize at = 0; at < length;) {
        jsize n = length-at < 256 ? length-at : 256;
        (*env)->SetByteArrayRegion(env, value, at, n, zeros);
        if (failed(env)) return;
        at += n;
    }
}
static jstring name(Context *c, JNIEnv *env, const uint8_t *p, size_t n) {
    if (!p || n == 0 || n > 1024 || memchr(p, 0, n)) return NULL;
    // Rust validates UTF-8. Use the explicit UTF-8 constructor, not JNI's
    // modified UTF-8, so non-BMP names agree with the Kotlin storage namespace.
    jbyteArray raw = bytes(env, p, n);
    if (!raw) return NULL;
    jstring encoding = (*env)->NewStringUTF(env, "UTF-8");
    if (failed(env) || !encoding) return NULL;
    jstring result = (jstring)(*env)->NewObject(env, c->string_class, c->string_utf8, raw, encoding);
    return failed(env) ? NULL : result;
}
static int32_t read_value(void *ptr, const uint8_t *key, size_t size,
                          uint8_t *out, size_t capacity, size_t *length) {
    if (!ptr || !out || !length || capacity < 4128) return -1;
    *length = 0;
    Context *c = ptr;
    int attached;
    JNIEnv *env = enter(c, &attached);
    if (!env) return -1;
    int32_t status = -1;
    jstring k = name(c, env, key, size);
    jbyteArray value = NULL;
    if (!k) goto done;
    value = (jbyteArray)(*env)->CallObjectMethod(env, c->provider, c->read, k);
    if (failed(env)) { value = NULL; goto done; }
    if (!value) { status = 0; goto done; }
    jsize n = (*env)->GetArrayLength(env, value);
    if (failed(env) || n < 32 || n > 4128) goto done;
    (*env)->GetByteArrayRegion(env, value, 0, n, (jbyte *)out);
    if (!failed(env)) { *length = (size_t)n; status = 1; }
done:
    erase(env, value);
    leave(c, env, attached);
    return status;
}
static int32_t mutate(void *ptr, const uint8_t *key, size_t size,
                      const uint8_t *expected, const uint8_t *next, size_t next_size, int deletion) {
    if (!ptr || next_size > 4096 || (deletion && !expected)) return -1;
    Context *c = ptr;
    int attached;
    JNIEnv *env = enter(c, &attached);
    if (!env) return -1;
    int32_t status = -1;
    jbyteArray value = NULL;
    jstring k = name(c, env, key, size);
    if (!k) goto done;
    jbyteArray version = expected ? bytes(env, expected, 32) : NULL;
    if (expected && !version) goto done;
    jboolean result;
    if (deletion) {
        result = (*env)->CallBooleanMethod(env, c->provider, c->delete_value, k, version);
    } else {
        value = bytes(env, next, next_size);
        if (!value) goto done;
        result = (*env)->CallBooleanMethod(env, c->provider, c->exchange, k, version, value);
    }
    if (!failed(env)) status = result ? 1 : 0;
done:
    erase(env, value);
    leave(c, env, attached);
    return status;
}
static int32_t exchange_value(void *ptr, const uint8_t *key, size_t size,
                              const uint8_t *expected, const uint8_t *next, size_t next_size) {
    return mutate(ptr, key, size, expected, next, next_size, 0);
}
static int32_t delete_value(void *ptr, const uint8_t *key, size_t size, const uint8_t *expected) {
    return mutate(ptr, key, size, expected, NULL, 0, 1);
}
static void release(void *ptr) {
    if (!ptr) return;
    Context *c = ptr;
    int attached;
    JNIEnv *env = enter(c, &attached);
    if (env) {
        (*env)->DeleteGlobalRef(env, c->provider);
        (*env)->DeleteGlobalRef(env, c->string_class);
        leave(c, env, attached);
    }
    free(c);
}
int32_t coppice_android_keystore_new(JNIEnv *env, jobject provider, CoppiceKeyStoreCallbacks *out) {
    if (!env || !provider || !out) return -1;
    memset(out, 0, sizeof(*out));
    Context *c = calloc(1, sizeof(*c));
    if (!c) return -1;
    jclass cls = NULL, string = NULL;
    if ((*env)->GetJavaVM(env, &c->vm) != JNI_OK) goto error;
    c->provider = (*env)->NewGlobalRef(env, provider);
    if (failed(env) || !c->provider) goto error;
    cls = (*env)->GetObjectClass(env, provider);
    if (failed(env) || !cls) goto error;
    c->read = (*env)->GetMethodID(env, cls, "read", "(Ljava/lang/String;)[B");
    if (failed(env) || !c->read) goto error;
    c->exchange = (*env)->GetMethodID(env, cls, "compareExchange", "(Ljava/lang/String;[B[B)Z");
    if (failed(env) || !c->exchange) goto error;
    c->delete_value = (*env)->GetMethodID(env, cls, "delete", "(Ljava/lang/String;[B)Z");
    if (failed(env) || !c->delete_value) goto error;
    string = (*env)->FindClass(env, "java/lang/String");
    if (failed(env) || !string) goto error;
    c->string_class = (*env)->NewGlobalRef(env, string);
    if (failed(env) || !c->string_class) goto error;
    c->string_utf8 = (*env)->GetMethodID(env, string, "<init>", "([BLjava/lang/String;)V");
    if (failed(env) || !c->string_utf8) goto error;
    (*env)->DeleteLocalRef(env, cls);
    (*env)->DeleteLocalRef(env, string);
    *out = (CoppiceKeyStoreCallbacks){c, read_value, exchange_value, delete_value, release};
    return 1;
error:
    failed(env);
    if (cls) (*env)->DeleteLocalRef(env, cls);
    if (string) (*env)->DeleteLocalRef(env, string);
    if (c->provider) (*env)->DeleteGlobalRef(env, c->provider);
    if (c->string_class) (*env)->DeleteGlobalRef(env, c->string_class);
    free(c);
    return -1;
}
