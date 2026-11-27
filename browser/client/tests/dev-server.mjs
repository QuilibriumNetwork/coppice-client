// Interoperability over a running local Quorum development stack
// (quorum-native/tools/dev-server/dev_server.py). Start it separately; this test never starts
// or stops it and never contacts any other service.
//
//   node tests/dev-server.mjs ../../build/browser/coppice-client.wasm [dev-server state directory]
//
// The WebAssembly endpoint posts delivery frames over HTTPS to the stack's TLS proxy, exactly
// as the native apps do. The native peer forwards its delivery frames to the same service
// and hosts the group's member-held owner; governance goes directly to that owner. The test
// registers one throwaway group with the stack's delivery admin API.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { atomicsTransport } from '../atomics.mjs';
import { hex, ok, peerRoutes, profile, provision, startPeer, text } from './helpers.mjs';

const wasmPath = path.resolve(process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname);
const state = path.resolve(process.argv[3] ?? new URL('../../../../quorum-native/build/dev-server', import.meta.url).pathname);
const ca = path.join(state, 'tls/ca.pem');
if (!process.env.NODE_EXTRA_CA_CERTS) {
  // Node reads extra trust anchors only at startup; trust the stack's throwaway CA.
  const run = spawnSync(process.execPath, [...process.execArgv, process.argv[1], wasmPath, state],
    { stdio: 'inherit', env: { ...process.env, NODE_EXTRA_CA_CERTS: ca } });
  process.exit(run.status ?? 1);
}

const release = await (await fetch('https://localhost:8443/dev/coppice-release.json')).json();
const delivery = JSON.parse(readFileSync(path.join(state, 'delivery/config.json'), 'utf8'));
const admin = readFileSync(path.join(state, 'delivery/admin.secret'), 'utf8').trim();
const module = await WebAssembly.compile(readFileSync(wasmPath));

test('a WebAssembly endpoint and a native endpoint converse through the local delivery service', async () => {
  assert.equal(new URL(release.delivery_url).hostname, 'localhost');
  const peer = await startPeer(['--delivery', `http://${delivery.http_listen}`, '--server', release.server_identity]);
  const browser = profile(module, 'dev-server');
  try {
    assert.equal(peer.server, release.server_identity);
    const registered = await fetch(`http://${delivery.admin_listen}/admin/groups`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${admin}`, 'Content-Type': 'application/octet-stream', 'X-Quorum-Protocol': '2' },
      body: Buffer.from(peer.setup.delivery, 'hex'),
    });
    assert.equal(registered.status, 204, await registered.text());

    // A transport whose next reply can be dropped after the service has processed it.
    const routes = peerRoutes(peer, release.delivery_url);
    const real = await atomicsTransport(routes);
    let loseNext = false;
    const transport = Object.assign((kind, route, body) => {
      const reply = real(kind, route, body);
      if (kind === 0 && loseNext && body[4] === 1) {
        loseNext = false;
        throw new Error('coppice_transport_unavailable');
      }
      return reply;
    }, { close: () => real.close() });

    const config = (mode) => ({ version: 1, mode, server: release.server_identity, owner_contact: peer.setup.owner_contact });
    const create = { kind: 'create', bootstrap: peer.setup.bootstrap, audience: { kind: 'group' } };
    let web = await browser.start({ transport });
    const opened = await web.open('endpoint', 'f1'.repeat(32), config(create));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    const native = await peer.request({ op: 'open', kind: 'endpoint', slot: 'f2'.repeat(32), config: config(create) });
    assert.equal(native.status, 0, JSON.stringify(native.value));
    const sides = [
      { client: web, handle: opened.handle, call(command) {
        return this.client.call(this.handle, command);
      } },
      { call: (command) => peer.request({ op: 'call', handle: native.handle, command }) },
    ];
    const members = [];
    for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
    await provision(sides, members);
    ok(await sides[0].call({ op: 'change_members', members, policy: { kind: 'all_retained' } }));
    ok(await sides[1].call({ op: 'sync' }));
    const read = async (side) => {
      ok(await side.call({ op: 'poll' }));
      return ok(await side.call({ op: 'messages', after: 0, limit: 32 })).messages.map((m) => text(m.bytes));
    };

    ok(await sides[0].call({ op: 'send', sequence: 1, bytes: hex('over https from wasm') }));
    assert.deepEqual(await read(sides[1]), ['over https from wasm']);
    ok(await sides[1].call({ op: 'send', sequence: 1, bytes: hex('from native through the service') }));
    assert.deepEqual(await read(sides[0]), ['over https from wasm', 'from native through the service']);

    // The real service stores an upload whose reply is lost; a reload retries it once.
    loseNext = true;
    const lost = ok(await sides[0].call({ op: 'send', sequence: 2, bytes: hex('ack lost over https') }));
    assert.equal(lost.upload_ok, false);
    assert.equal(lost.operation.upload_pending, true);
    await web.stop();
    web = await browser.start({ routes });
    const reopened = await web.open('endpoint', 'f1'.repeat(32), config({ kind: 'existing' }));
    assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
    Object.assign(sides[0], { client: web, handle: reopened.handle });
    const retried = ok(await sides[0].call({ op: 'send', sequence: 2, bytes: hex('ack lost over https') }));
    assert.equal(retried.operation.message_id, lost.operation.message_id);
    assert.equal(retried.operation.upload_pending, false);
    const messages = await read(sides[1]);
    assert.deepEqual(messages, ['over https from wasm', 'from native through the service', 'ack lost over https']);
    await web.stop();
  } finally {
    peer.stop();
    rmSync(browser.dir, { recursive: true, force: true });
  }
});
