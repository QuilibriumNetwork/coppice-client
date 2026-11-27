#ifndef COPPICE_ANDROID_KEYSTORE_H
#define COPPICE_ANDROID_KEYSTORE_H
#include <jni.h>
#include "coppice_keystore.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Retain an org.coppice.client.CoppiceKeyStore. Returns 1 or -1, with Java
 * exceptions cleared. On success transfer the callbacks to MobileKeyStore;
 * otherwise release them exactly once. The caller owns no context on failure.
 * No provider method runs on creation. Callbacks attach their thread if needed.
 */
int32_t coppice_android_keystore_new(JNIEnv *, jobject, CoppiceKeyStoreCallbacks *);
#ifdef __cplusplus
}
#endif
#endif
