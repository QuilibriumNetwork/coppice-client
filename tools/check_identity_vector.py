#!/usr/bin/env python3
"""Check the identity vector using Python hashlib and the unmodified PQClean wrapper.

This compiles a separate reference executable with a fixed, test-only random source.
It never replaces liboqs's process RNG in an application or changes vendored sources.
Run a host Cargo build first. --write intentionally replaces the public test fixture.
"""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--write', action='store_true')
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
engine = root/'engine'
phrase = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
application = 'quorum.account.v2'
version = (1).to_bytes(4, 'big')
def transcript(parts):
    return len(parts).to_bytes(4, 'big') + b''.join(len(p).to_bytes(4, 'big') + p for p in parts)
seed = hashlib.pbkdf2_hmac('sha512', phrase.encode(), b'mnemonic', 2048, 64)
derived = hashlib.shake_256(transcript([b'Coppice account root seed', version, application.encode(), seed])).digest(48)
libraries = sorted((root/'target/debug/build').glob('coppice-*/out/lib/liboqs.a'))
if not libraries:
    raise SystemExit('Build the client for the host before checking the identity vector')
library = libraries[-1]
source_dir = engine/'vendor/liboqs/src/sig/falcon/pqclean_falcon-padded-512_clean'
rename = '\n'.join(f'#define PQCLEAN_FALCONPADDED512_CLEAN_crypto_sign{suffix} fixture_sign{suffix}' for suffix in ['_keypair', '_signature', '_verify', '_open', ''])
reference = '''#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>
#include "randombytes.h"
#undef randombytes
#define randombytes fixture_randombytes
static void fixture_randombytes(uint8_t *out, size_t length) {
    static const uint8_t seed[48] = {SEED};
    if (length != 48) abort();
    memcpy(out, seed, 48);
}
RENAME
#include "pqclean.c"
int main(void) {
    uint8_t pk[897], sk[1281];
    OQS_init();
    if (fixture_sign_keypair(pk,sk)) return 1;
    for (size_t i=0;i<sizeof(pk);i++) printf("%02x",pk[i]);
    puts("");
    OQS_MEM_cleanse(sk,sizeof(sk));
    return 0;
}
'''.replace('SEED', ','.join(str(b) for b in derived)).replace('RENAME', rename)
with tempfile.TemporaryDirectory(prefix='coppice-identity-vector-') as tmp:
    path = Path(tmp)
    (path/'reference.c').write_text(reference)
    subprocess.run(['cc','-O2','-std=c11','-I'+str(source_dir),'-I'+str(engine/'vendor/liboqs/src/common/pqclean_shims'),'-I'+str(library.parent.parent/'build/include'),str(path/'reference.c'),str(library),'-lm','-lpthread','-o',str(path/'reference')],check=True)
    public = bytes.fromhex(subprocess.check_output([str(path/'reference')],text=True).strip())
assert len(public) == 897
account = hashlib.shake_256(transcript([b'Coppice account identity',version,b'account'])+transcript([application.encode(),public])).digest(32)
fixture = {'version':1,'application':application,'mnemonic':phrase,'passphrase':'','bip39_seed':seed.hex(),'falcon_seed':derived.hex(),'public_key':public.hex(),'account_id':account.hex()}
target = root/'tests/fixtures/identity-v1.json'
if args.write:
    target.parent.mkdir(parents=True,exist_ok=True)
    target.write_text(json.dumps(fixture,indent=2)+'\n')
elif json.loads(target.read_text()) != fixture:
    raise SystemExit('Identity contract differs from the independent reference vector')
print('Identity vector: Python BIP39/SHAKE transcripts and unmodified PQClean key generation match')
