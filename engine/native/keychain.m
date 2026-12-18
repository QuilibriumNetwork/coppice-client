#include <Security/Security.h>
#import <LocalAuthentication/LocalAuthentication.h>
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
int32_t coppice_keychain_delete(const uint8_t *,size_t,const uint8_t *,size_t,const uint8_t *);
static CFMutableDictionaryRef query(const uint8_t *service,size_t sl,const uint8_t *name,size_t nl) {
    CFStringRef s=CFStringCreateWithBytes(NULL,service,(CFIndex)sl,kCFStringEncodingUTF8,false);
    CFStringRef n=CFStringCreateWithBytes(NULL,name,(CFIndex)nl,kCFStringEncodingUTF8,false);
    if(!s||!n){if(s)CFRelease(s);if(n)CFRelease(n);return NULL;}
    CFMutableDictionaryRef q=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    if(q){CFDictionarySetValue(q,kSecClass,kSecClassGenericPassword);CFDictionarySetValue(q,kSecAttrService,s);CFDictionarySetValue(q,kSecAttrAccount,n);CFDictionarySetValue(q,kSecAttrSynchronizable,kCFBooleanFalse);CFDictionarySetValue(q,kSecUseDataProtectionKeychain,kCFBooleanTrue);LAContext *context=[LAContext new];context.interactionNotAllowed=YES;CFDictionarySetValue(q,kSecUseAuthenticationContext,(__bridge CFTypeRef)context);}
    CFRelease(s);CFRelease(n);return q;
}
int32_t coppice_keychain_read(const uint8_t *s,size_t sl,const uint8_t *n,size_t nl,uint8_t *out,size_t capacity,size_t *len,uint8_t *version_out){
    CFMutableDictionaryRef q=query(s,sl,n,nl);if(!q)return errSecAllocate;
    CFDictionarySetValue(q,kSecReturnData,kCFBooleanTrue);
    CFDictionarySetValue(q,kSecReturnAttributes,kCFBooleanTrue);
    CFDictionarySetValue(q,kSecMatchLimit,kSecMatchLimitOne);
    CFTypeRef result=NULL;
    OSStatus status=SecItemCopyMatching(q,&result);CFRelease(q);
    if(status==errSecSuccess){
        if(!result||CFGetTypeID(result)!=CFDictionaryGetTypeID())status=errSecDecode;
        else {
            CFDictionaryRef dict=(CFDictionaryRef)result;
            CFTypeRef data=CFDictionaryGetValue(dict,kSecValueData);
            CFTypeRef tag=CFDictionaryGetValue(dict,kSecAttrGeneric);
            if(!data||CFGetTypeID(data)!=CFDataGetTypeID()||!tag||CFGetTypeID(tag)!=CFDataGetTypeID()||CFDataGetLength((CFDataRef)tag)!=32)status=errSecDecode;
            else {
                CFIndex count=CFDataGetLength((CFDataRef)data);
                if(count<0||(size_t)count>capacity)status=errSecBufferTooSmall;
                else {
                    memcpy(out,CFDataGetBytePtr((CFDataRef)data),(size_t)count);
                    memcpy(version_out,CFDataGetBytePtr((CFDataRef)tag),32);
                    *len=(size_t)count;
                }
            }
        }
    }
    if(result)CFRelease(result);return status;
}
int32_t coppice_keychain_cas(const uint8_t *s,size_t sl,const uint8_t *n,size_t nl,const uint8_t *expected,const uint8_t *value,size_t size,const uint8_t *next_digest){
    CFMutableDictionaryRef q=query(s,sl,n,nl);if(!q)return errSecAllocate;
    CFDataRef data=CFDataCreate(NULL,value,(CFIndex)size),tag=CFDataCreate(NULL,next_digest,32);
    CFMutableDictionaryRef changes=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
    if(!data||!tag||!changes){if(data)CFRelease(data);if(tag)CFRelease(tag);if(changes)CFRelease(changes);CFRelease(q);return errSecAllocate;}
    CFDictionarySetValue(changes,kSecValueData,data);CFDictionarySetValue(changes,kSecAttrGeneric,tag);
    OSStatus status;
    if(expected){CFDataRef old=CFDataCreate(NULL,expected,32);if(!old)status=errSecAllocate;else{CFDictionarySetValue(q,kSecAttrGeneric,old);status=SecItemUpdate(q,changes);CFRelease(old);}}
    else{CFDictionarySetValue(q,kSecAttrAccessible,kSecAttrAccessibleWhenUnlockedThisDeviceOnly);CFDictionarySetValue(q,kSecValueData,data);CFDictionarySetValue(q,kSecAttrGeneric,tag);status=SecItemAdd(q,NULL);}
    CFRelease(changes);CFRelease(tag);CFRelease(data);CFRelease(q);return status;
}
int32_t coppice_keychain_delete(const uint8_t *s,size_t sl,const uint8_t *n,size_t nl,const uint8_t *expected){
    CFMutableDictionaryRef q=query(s,sl,n,nl);if(!q)return errSecAllocate;
    CFDataRef tag=CFDataCreate(NULL,expected,32);if(!tag){CFRelease(q);return errSecAllocate;}
    CFDictionarySetValue(q,kSecAttrGeneric,tag);OSStatus status=SecItemDelete(q);
    CFRelease(tag);CFRelease(q);return status;
}
