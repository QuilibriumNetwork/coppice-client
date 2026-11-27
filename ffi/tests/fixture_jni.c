/* Offline fixture adapter; this file is excluded from production JNI builds. */
#include "fixture.h"
#include <jni.h>
#include <stdlib.h>
#define CAPACITY (8u * 1024u * 1024u)
JNIEXPORT jboolean JNICALL Java_org_coppice_client_NativeFixture_register(JNIEnv *env,jobject self,jbyteArray config) {
    (void)self;if(!config)return JNI_FALSE;
    jsize length=(*env)->GetArrayLength(env,config);if(length<0 || length>64*1024)return JNI_FALSE;
    jbyte *bytes=(*env)->GetByteArrayElements(env,config,NULL);if(!bytes)return JNI_FALSE;
    int status=coppice_fixture_register((uint8_t *)bytes,(size_t)length);
    (*env)->ReleaseByteArrayElements(env,config,bytes,JNI_ABORT);return status==1 ? JNI_TRUE:JNI_FALSE;
}
JNIEXPORT jbyteArray JNICALL Java_org_coppice_client_NativeFixture_setup(JNIEnv *env,jobject self) {
    (void)self; uint8_t *out=malloc(CAPACITY);if(!out)return NULL;size_t length=0;
    int status=coppice_fixture_setup(out,CAPACITY,&length);jbyteArray value=NULL;
    if(status==1 && length<=CAPACITY){value=(*env)->NewByteArray(env,(jsize)length);if(value)(*env)->SetByteArrayRegion(env,value,0,(jsize)length,(jbyte *)out);}
    free(out);return value;
}
JNIEXPORT jbyteArray JNICALL Java_org_coppice_client_NativeFixture_exchange(JNIEnv *env,jobject self,jint kind,jbyteArray route,jbyteArray request) {
    (void)self;if(!route || !request || (*env)->GetArrayLength(env,route)!=32)return NULL;
    jsize size=(*env)->GetArrayLength(env,request);if(size<0 || (size_t)size>CAPACITY)return NULL;
    jbyte *r=(*env)->GetByteArrayElements(env,route,NULL);if(!r)return NULL;
    jbyte *bytes=(*env)->GetByteArrayElements(env,request,NULL);if(!bytes){(*env)->ReleaseByteArrayElements(env,route,r,JNI_ABORT);return NULL;}
    uint8_t *out=malloc(CAPACITY);size_t length=0;jbyteArray value=NULL;
    if(out){int status=coppice_fixture_exchange((uint32_t)kind,(uint8_t *)r,(uint8_t *)bytes,(size_t)size,out,CAPACITY,&length);
        if(status==1 && length<=CAPACITY){value=(*env)->NewByteArray(env,(jsize)length);if(value)(*env)->SetByteArrayRegion(env,value,0,(jsize)length,(jbyte *)out);}free(out);}
    (*env)->ReleaseByteArrayElements(env,route,r,JNI_ABORT);(*env)->ReleaseByteArrayElements(env,request,bytes,JNI_ABORT);return value;
}
