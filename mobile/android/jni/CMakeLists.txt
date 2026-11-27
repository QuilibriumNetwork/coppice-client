cmake_minimum_required(VERSION 3.22)
project(coppice_android_keystore C)
add_library(coppice_android_keystore STATIC coppice_android_keystore.c)
target_include_directories(coppice_android_keystore PUBLIC . ../../../include)
target_compile_features(coppice_android_keystore PRIVATE c_std_11)
target_compile_options(coppice_android_keystore PRIVATE -Wall -Wextra -Werror)
set_target_properties(coppice_android_keystore PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Optional complete endpoint JNI bridge; the caller supplies its pinned ABI/NDK
# engine build. The existing storage-only target remains usable independently.
if(DEFINED COPPICE_ENGINE_LIBRARY)
    add_library(coppice_engine SHARED IMPORTED)
    set_target_properties(coppice_engine PROPERTIES IMPORTED_LOCATION "${COPPICE_ENGINE_LIBRARY}")
    add_library(coppice_mobile_jni SHARED coppice_mobile_jni.c)
    target_link_libraries(coppice_mobile_jni PRIVATE coppice_android_keystore coppice_engine)
    target_compile_features(coppice_mobile_jni PRIVATE c_std_11)
    target_compile_options(coppice_mobile_jni PRIVATE -Wall -Wextra -Werror)
    target_link_options(coppice_mobile_jni PRIVATE -Wl,--no-undefined -Wl,-z,relro,-z,now
                        -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
endif()
