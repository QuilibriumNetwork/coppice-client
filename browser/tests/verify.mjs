import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import { Worker, isMainThread, workerData } from 'node:worker_threads';
import { createAccountVerifier } from '../verifier.mjs';

if (isMainThread) {
  const wasm = await readFile(process.argv[2]);
  const native = spawnSync('cargo', ['run', '--offline', '--locked', '--quiet', '--example', 'public_statements'],
    { cwd: new URL('../', import.meta.url), encoding: 'utf8' });
  if (native.status !== 0) throw new Error(native.stderr || 'Native account fixture failed');
  const worker = new Worker(new URL(import.meta.url), { workerData: { wasm, data: JSON.parse(native.stdout) } });
  await new Promise((resolve, reject) => {
    worker.once('error', reject);
    worker.once('exit', status => status === 0 ? resolve() : reject(new Error('Verifier worker failed')));
  });
  console.log('WebAssembly worker verified native Falcon device additions and revocation, the public identity vector, child group certificates, group documents, changed pins, signed forks, skipped revisions and malformed input');
} else {
  const { wasm, data } = workerData;
  const module = await WebAssembly.compile(wasm);
  assert.deepEqual(WebAssembly.Module.exports(module).map(item => item.name).sort(),
    ['_initialize', 'coppice_verifier_buffer', 'coppice_verify_child_group', 'coppice_verify_group_document', 'coppice_verify_statement', 'memory']);
  const verifier = await createAccountVerifier(module);
  const certificate = data.childCertificate;
  assert.equal(verifier.verifyChildGroup(certificate), true);
  for (const changes of [
    { parent: certificate.child }, { child: certificate.parent }, { context: '25'.repeat(32) },
    { parentAuthority: certificate.childAuthority }, { childAuthority: certificate.parentAuthority },
    { parentAuthority: data.publicKey }, { signature: '00'.repeat(666) },
    { parentAuthority: new Uint8Array(256 * 1024 + 1) }, { signature: new Uint8Array(665) },
  ]) assert.throws(() => verifier.verifyChildGroup({ ...certificate, ...changes }));
  assert.equal(verifier.verifyChildGroup({ ...certificate, context: Uint8Array.from(Buffer.from(certificate.context, 'hex')) }), true);
  const document = { ...data.groupDocument, revision: BigInt(data.groupDocument.revision) };
  assert.equal(verifier.verifyGroupDocument(document), true);
  for (const changes of [
    { group: certificate.child }, { owner: certificate.childAuthority }, { scope: certificate.context },
    { digest: '25'.repeat(32) }, { signature: certificate.signature }, { revision: document.revision - 1n },
    { revision: 0n }, { revision: document.revision + 1n }, { revision: Number.MAX_SAFE_INTEGER + 1 },
  ]) assert.throws(() => verifier.verifyGroupDocument({ ...document, ...changes }));
  const encode = value => new TextEncoder().encode(JSON.stringify(value));
  const pins = { application: data.application, deployment: data.deployment, publicKey: '0x' + data.publicKey };
  const check = (statement, previous = null, changes = {}) => verifier.verifyStatement({
    ...pins, statement: encode(statement), previous: previous && encode(previous), ...changes,
  });
  for (const [i, [statement, prior]] of [[data.one, null], [data.two, data.one], [data.three, data.two]].entries()) {
    assert.deepEqual(check(statement, prior), { account: data.account, digest: data.digests[i], revision: BigInt(i + 1) });
  }
  assert.equal(data.full.devices.length, 64);
  assert.equal(check(data.full).digest, data.fullDigest);
  const external = check(data.external.statement, null, {
    application: data.external.application, publicKey: data.external.publicKey,
  });
  assert.equal(external.account, data.external.account);
  assert.notEqual(external.account, data.account);
  assert.throws(() => check(data.one, null, { publicKey: '00'.repeat(57) }));
  assert.throws(() => check(data.three, data.one));
  assert.throws(() => check(data.three, data.fork));
  assert.throws(() => check(data.one, data.two));
  assert.throws(() => check(data.two, data.two));
  assert.throws(() => check(data.one, null, { application: 'another.domain' }));
  assert.throws(() => check(data.one, null, { deployment: '55'.repeat(32) }));
  assert.throws(() => check(data.one, null, { publicKey: data.alternateKey }));
  assert.throws(() => check({ ...data.two, devices: [] }, data.one));
  assert.throws(() => check(data.two, { ...data.one, signature: '00'.repeat(data.one.signature.length / 2) }));
  assert.throws(() => check(data.one, null, { statement: new Uint8Array(256 * 1024 + 1) }));
  assert.throws(() => check(data.one, null, { previous: new Uint8Array() }));
  assert.throws(() => check(data.one, null, { statement: new Uint8Array([0xff]) }));
  assert.deepEqual(check(data.one), { account: data.account, digest: data.digests[0], revision: 1n });
}
