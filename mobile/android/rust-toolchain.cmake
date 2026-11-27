# Supply this as CMAKE_TOOLCHAIN_FILE when cross-compiling the Rust/liboqs crate.
if(NOT DEFINED ENV{ANDROID_NDK_HOME} OR NOT DEFINED ENV{COPPICE_ANDROID_ABI})
    message(FATAL_ERROR "Set ANDROID_NDK_HOME and COPPICE_ANDROID_ABI")
endif()
set(ANDROID_ABI "$ENV{COPPICE_ANDROID_ABI}" CACHE STRING "Android ABI")
set(ANDROID_PLATFORM android-28 CACHE STRING "Minimum Android API")
include("$ENV{ANDROID_NDK_HOME}/build/cmake/android.toolchain.cmake")
