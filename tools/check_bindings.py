#!/usr/bin/env python3
"""Exercise actual Swift/C and Kotlin/JNI bindings with Rust E2EE and SQLite.

The fixture service is a separate test-only dynamic library: volatile delivery
and a fixture owner for the original endpoint cases. Additional cases exercise
real protected native owners, explicit policies and recipient-bound bootstrap.
There are no sockets or accounts. Native test keys do not use OS credential stores.
"""
from pathlib import Path
import argparse,os,subprocess,sys
ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--engine-library',type=Path,help='Optional prebuilt aggregate dylib exposing the same C ABI')
args=parser.parse_args()
OUT=ROOT/('build/binding-check-aggregate' if args.engine_library else 'build/binding-check');OUT.mkdir(parents=True,exist_ok=True)
def run(args):subprocess.run([str(a) for a in args],cwd=ROOT,check=True,timeout=300)
run(['cargo','build','--manifest-path',ROOT/'Cargo.toml','--locked','--offline','-p','coppice-mobile','--lib','--example','native_fixture'])
LIB=ROOT/'target/debug';EXAMPLES=LIB/'examples'
if sys.platform!='darwin':raise SystemExit('The combined Swift/JVM host check currently requires macOS; Rust and Android checks are portable.')
engine=args.engine_library.resolve(strict=True) if args.engine_library else LIB/'libcoppice_mobile.dylib'
if not engine.name.startswith('lib') or engine.suffix!='.dylib':raise SystemExit('Expected a prebuilt libNAME.dylib')
engine_link='-l'+engine.name[3:-6]
JAVA=Path(subprocess.check_output(['/usr/libexec/java_home'],text=True).strip())
JNI=ROOT/'mobile/android/jni'
run(['clang','-dynamiclib','-std=c11','-Wall','-Wextra','-Werror','-I',JAVA/'include','-I',JAVA/'include/darwin','-I',ROOT/'include','-I',JNI,
     JNI/'coppice_mobile_jni.c',JNI/'coppice_android_keystore.c',ROOT/'ffi/tests/fixture_jni.c',
     '-L',engine.parent,'-L',EXAMPLES,engine_link,'-lnative_fixture','-Wl,-rpath,'+str(engine.parent),'-Wl,-rpath,'+str(EXAMPLES),'-o',OUT/'libcoppice_mobile_jni.dylib'])
run(['swiftc','-swift-version','5','-parse-as-library','-module-cache-path',OUT/'swift-cache','-I',ROOT/'include','-import-objc-header',ROOT/'ffi/tests/fixture.h',
     ROOT/'mobile/apple/CoppiceEndpoint.swift',ROOT/'mobile/apple/CoppiceKeychain.swift',ROOT/'ffi/tests/Bindings.swift',ROOT/'ffi/tests/OwnerBindings.swift',ROOT/'ffi/tests/AccountBindings.swift',
     '-L',engine.parent,'-L',EXAMPLES,engine_link,'-lnative_fixture','-Xlinker','-rpath','-Xlinker',engine.parent,'-Xlinker','-rpath','-Xlinker',EXAMPLES,'-o',OUT/'swift-tests'])
run([OUT/'swift-tests'])
CACHE=Path.home()/'.gradle/caches/modules-2/files-2.1'
def jar(group,artifact,version):
    values=list((CACHE/group/artifact/version).glob('*/*.jar'))
    if len(values)!=1:raise SystemExit(f'Need cached {group}:{artifact}:{version}')
    return str(values[0])
stdlib=jar('org.jetbrains.kotlin','kotlin-stdlib','2.1.20');annotations=jar('org.jetbrains','annotations','23.0.0')
compiler=[jar('org.jetbrains.kotlin','kotlin-compiler-embeddable','2.1.20'),stdlib,annotations,jar('org.jetbrains.kotlinx','kotlinx-coroutines-core-jvm','1.9.0'),jar('org.jetbrains.kotlin','kotlin-script-runtime','2.0.21'),jar('org.jetbrains.kotlin','kotlin-reflect','2.2.0'),jar('org.jetbrains.intellij.deps','trove4j','1.0.20200330')]
classpath=os.pathsep.join([stdlib,annotations,jar('org.json','json','20180813')])
run(['java','-cp',os.pathsep.join(compiler),'org.jetbrains.kotlin.cli.jvm.K2JVMCompiler','-no-stdlib','-no-reflect','-jvm-target','17','-classpath',classpath,'-d',OUT/'kotlin',ROOT/'mobile/android/src/main/kotlin/org/coppice/client/CoppiceEndpoint.kt',ROOT/'ffi/tests/Bindings.kt',ROOT/'ffi/tests/OwnerBindings.kt',ROOT/'ffi/tests/AccountBindings.kt'])
run(['java','-Djava.library.path='+str(OUT),'-cp',str(OUT/'kotlin')+os.pathsep+classpath,'org.coppice.client.BindingsKt'])
sdk=subprocess.check_output(['xcrun','--sdk','iphoneos','--show-sdk-path'],text=True).strip()
run(['swiftc','-typecheck','-warnings-as-errors','-swift-version','5','-parse-as-library','-target','arm64-apple-ios17.0','-sdk',sdk,'-module-cache-path',OUT/'ios-cache','-I',ROOT/'include',*sorted((ROOT/'mobile/apple').glob('*.swift'))])
print('Complete shared Apple SDK: physical iOS source typecheck PASS')
