// Node tests of the WebAssembly client against the native SDK.
//
//   node tests/client.mjs ../../build/browser/coppice-client.wasm
//
// The native peer (examples/native_peer.rs) runs the same request language on the native
// SDK and hosts the engine's delivery service and a member-held owner over loopback HTTP.
import test, { afterEach, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { copyFileSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { SyncFilePool } from '../storage.mjs';
import { relayRoutes } from '../transport.mjs';
import { nodeBackend } from '../node.mjs';
import {
  backup, editDatabase, hex, ok, peerRoutes, poolFiles, profile, provision, startPeer, text, vector,
} from './helpers.mjs';

const wasmPath = process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname;
const module = await WebAssembly.compile(readFileSync(wasmPath));
const application = vector.application;
const deployment = '42'.repeat(32);
const slot = (byte) => byte.repeat(32);
let peer;
// Each test gets its own native peer: a fresh owner, group and delivery service.
beforeEach(async () => {
  peer = await startPeer();
});
afterEach(() => peer?.stop());

const accountConfig = (mode) => ({ version: 1, application, deployment, mode });
const context = (account, statement) => ({ application, deployment, account, statement });

test('accounts derive the native root, authorize this device and reopen after a reload', async () => {
  const browser = profile(module, 'account');
  let web = await browser.start();
  assert.equal(ok(await web.capabilities()).storage, 'browser-sealed');
  const derived = ok(await web.identity({ op: 'derive', application, seed: vector.bip39_seed }));
  assert.equal(derived.account, vector.account_id);
  assert.equal(derived.public_key, vector.public_key);
  assert.notEqual(ok(await web.identity({ op: 'derive', application: 'other.application', seed: vector.bip39_seed })).account, vector.account_id);
  assert.equal((await web.identity({ op: 'derive', application: 'bad domain', seed: vector.bip39_seed })).status, 1);
  assert.equal((await web.identity({ op: 'derive', application, seed: '00' })).status, 1);

  const opened = await web.open('account', slot('a1'), accountConfig({ kind: 'create', seed: vector.bip39_seed }));
  assert.equal(opened.status, 0, JSON.stringify(opened.value));
  const created = opened.value.ok;
  assert.equal(created.account, vector.account_id);
  assert.equal(created.revision, 0);
  assert.ok(!JSON.stringify(opened).includes(vector.bip39_seed));
  const handle = opened.handle;
  // The device lease is exclusive, as on native.
  assert.notEqual((await web.open('account', slot('a1'), accountConfig({ kind: 'existing', account: vector.account_id }))).status, 0);
  assert.notEqual((await web.call(handle, { op: 'enrollment', seed: '99'.repeat(64) })).status, 0);
  const { statement } = ok(await web.call(handle, { op: 'enrollment', seed: vector.bip39_seed }));
  const verify = { op: 'verify_statement', context: context(vector.account_id, statement) };
  const inBrowser = ok(await web.identity(verify));
  const native = ok(await peer.request({ op: 'identity', command: verify }));
  assert.deepEqual(inBrowser, native);
  assert.equal(native.devices.length, 1);
  assert.equal(native.devices[0].id, created.device_id);

  const body = hex('{"text":"café 🌳"}');
  const signing = { op: 'request', statement, method: 'POST', target: '/v2/profile?q=a%2Fb', body, timestamp: 1000 };
  assert.notEqual((await web.call(handle, signing)).status, 0, 'signing requires the observed pin');
  ok(await web.call(handle, { op: 'observe', statement }));
  const proof = ok(await web.call(handle, signing));
  const check = (proofValue, requestBody = body) => peer.request({ op: 'identity', command: {
    op: 'verify_request', context: context(vector.account_id, statement), proof: proofValue,
    method: 'POST', target: '/v2/profile?q=a%2Fb', body: requestBody, now: 1000,
  } });
  assert.equal((await check(proof.proof ?? proof)).status, 0);
  assert.notEqual((await check(proof.proof ?? proof, hex('{"text":"changed"}'))).status, 0);
  const binary = await web.accountRequest(handle, { statement, method: 'POST', target: '/v2/profile?q=a%2Fb', timestamp: 1000 },
    Buffer.from('{"text":"café 🌳"}'));
  assert.equal(binary.status, 0);
  assert.equal((await check(binary.value.ok.proof ?? binary.value.ok)).status, 0);
  await web.stop();

  // A page reload: a new module instance over the same protected storage, without the seed.
  web = await browser.start();
  assert.equal(ok(await web.probe('account', slot('a1'))).present, true);
  assert.equal(ok(await web.probe('account', slot('a2'))).present, false);
  assert.notEqual((await web.open('account', slot('a1'), accountConfig({ kind: 'existing', account: '77'.repeat(32) }))).status, 0);
  const reopened = await web.open('account', slot('a1'), accountConfig({ kind: 'existing', account: vector.account_id }));
  assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
  assert.equal(reopened.value.ok.device_id, created.device_id);
  assert.equal(reopened.value.ok.revision, 1);
  const again = ok(await web.call(reopened.handle, signing));
  assert.equal((await check(again.proof ?? again)).status, 0);
  await web.stop();
  rmSync(browser.dir, { recursive: true, force: true });
});

test('protected storage fails closed on lost keys, tampering and a second writer', async () => {
  const browser = profile(module, 'storage');
  let web = await browser.start();
  const config = accountConfig({ kind: 'create', seed: vector.bip39_seed });
  const { handle } = await web.open('account', slot('b1'), config);
  const { statement } = ok(await web.call(handle, { op: 'enrollment', seed: vector.bip39_seed }));
  ok(await web.call(handle, { op: 'observe', statement }));
  // A second worker cannot open the same storage while the first holds it.
  await assert.rejects(async () => SyncFilePool.open(await nodeBackend(browser.pool)), /coppice_storage_busy/);
  await web.stop();

  const existing = accountConfig({ kind: 'existing', account: vector.account_id });
  const files = poolFiles(browser.pool);
  const vault = files.get('/coppice/vault.sqlite');
  const dataKey = files.get('/coppice/data-key');
  assert.ok(vault && dataKey);

  // A different master key cannot unwrap the data key; a missing one is never recreated.
  const master = backup(browser.masterKey);
  writeFileSync(browser.masterKey, crypto.getRandomValues(new Uint8Array(32)));
  await assert.rejects(browser.start(), /coppice_key_missing/);
  unlinkSync(browser.masterKey);
  await assert.rejects(browser.start(), /coppice_key_missing/);
  copyFileSync(master, browser.masterKey);

  // A lost wrapped data key with protected files present fails closed.
  const wrapped = backup(dataKey);
  const cleared = readFileSync(dataKey);
  cleared.fill(0, 0, 4096);
  writeFileSync(dataKey, cleared);
  await assert.rejects(browser.start(), /coppice_key_missing/);
  copyFileSync(wrapped, dataKey);

  // Changing any sealed byte, or moving a sealed value to another name, fails authentication.
  const original = backup(vault);
  editDatabase(vault, (db) => db.exec("UPDATE sealed SET record = substr(record, 1, length(record) - 1) || x'00' WHERE slot <> zeroblob(32)"));
  web = await browser.start();
  assert.notEqual((await web.open('account', slot('b1'), existing)).status, 0);
  await web.stop();
  copyFileSync(original, vault);
  editDatabase(vault, (db) => {
    const rows = db.prepare('SELECT slot, record FROM sealed WHERE slot <> zeroblob(32) ORDER BY slot').all();
    assert.ok(rows.length >= 2);
    db.prepare('UPDATE sealed SET record = ? WHERE slot = ?').run(rows[1].record, rows[0].slot);
    db.prepare('UPDATE sealed SET record = ? WHERE slot = ?').run(rows[0].record, rows[1].slot);
  });
  web = await browser.start();
  assert.notEqual((await web.open('account', slot('b1'), existing)).status, 0);
  await web.stop();
  // A vault whose key check value was removed is not reinitialized under the data key.
  copyFileSync(original, vault);
  editDatabase(vault, (db) => db.exec('DELETE FROM sealed WHERE slot = zeroblob(32)'));
  await assert.rejects(browser.start(), /coppice_storage_unavailable/);

  copyFileSync(original, vault);
  web = await browser.start();
  const reopened = await web.open('account', slot('b1'), existing);
  assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
  assert.equal(reopened.value.ok.revision, 1);
  await web.stop();
  rmSync(browser.dir, { recursive: true, force: true });
});

const endpointConfig = (mode) => ({ version: 1, mode, server: peer.server, owner_contact: peer.setup.owner_contact });

/** A WebAssembly endpoint and a native endpoint in the peer's group, provisioned and admitted. */
async function joinGroup(browser, slots, audience = { kind: 'group' }) {
  const web = await browser.start({ routes: peerRoutes(peer) });
  const create = { kind: 'create', bootstrap: peer.setup.bootstrap, audience };
  const opened = await web.open('endpoint', slots[0], endpointConfig(create));
  assert.equal(opened.status, 0, JSON.stringify(opened.value));
  const native = await peer.request({ op: 'open', kind: 'endpoint', slot: slots[1], config: endpointConfig(create) });
  assert.equal(native.status, 0, JSON.stringify(native.value));
  const sides = [
    { name: 'wasm', client: web, handle: opened.handle, call(command) {
      return this.client.call(this.handle, command);
    } },
    { name: 'native', handle: native.handle, call: (command) => peer.request({ op: 'call', handle: native.handle, command }) },
  ];
  const members = [];
  for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
  await provision(sides, members);
  ok(await sides[0].call({ op: 'change_members', members, policy: { kind: 'all_retained' } }));
  ok(await sides[1].call({ op: 'sync' }));
  return { web, sides, members };
}

async function received(side, after = 0) {
  ok(await side.call({ op: 'poll' }));
  return ok(await side.call({ op: 'messages', after, limit: 32 })).messages;
}

test('a WebAssembly endpoint and a native endpoint exchange messages and recover interrupted sends', async () => {
  const browser = profile(module, 'group');
  let { web, sides, members } = await joinGroup(browser, [slot('c1'), slot('c2')]);
  const [wasm, native] = sides;

  const first = ok(await wasm.call({ op: 'send', sequence: 1, bytes: hex('hello from wasm') }));
  assert.equal(first.upload_ok, true);
  assert.equal(first.operation.upload_pending, false);
  let messages = await received(native);
  assert.equal(messages.length, 1);
  assert.equal(text(messages[0].bytes), 'hello from wasm');
  assert.equal(messages[0].sender, members[0]);
  assert.equal(messages[0].id, first.operation.message_id);
  ok(await native.call({ op: 'send', sequence: 1, bytes: hex('hello from native') }));
  messages = await received(wasm);
  assert.deepEqual(messages.map((m) => [text(m.bytes), m.sender]), [['hello from wasm', members[0]], ['hello from native', members[1]]]);

  // The delivery service stores the upload but its acknowledgment is lost.
  const before = (await peer.control('fault', { lose_next_put: true })).uploads.length;
  const lost = ok(await wasm.call({ op: 'send', sequence: 2, bytes: hex('second, ack lost') }));
  assert.equal(lost.upload_ok, false);
  assert.equal(lost.operation.upload_pending, true);
  const uploads = (await peer.control('fault')).uploads;
  assert.equal(uploads.length, before + 1, 'exactly one upload reached the service');
  const inspected = ok(await wasm.call({ op: 'send_operation', sequence: 2, bytes: hex('second, ack lost') }));
  assert.deepEqual(inspected.operation, lost.operation);
  assert.equal((await wasm.call({ op: 'send_operation', sequence: 2, bytes: hex('a different draft') })).value.error, 'conflict');
  assert.equal(ok(await wasm.call({ op: 'send_operation', sequence: 3, bytes: hex('unused') })).operation, null);
  const endpointFiles = poolFiles(browser.pool);
  await web.stop();

  // Reload the page: the retry reuses the committed ciphertext and the peer sees one copy.
  web = await browser.start({ routes: peerRoutes(peer) });
  const reopened = await web.open('endpoint', slot('c1'), endpointConfig({ kind: 'existing' }));
  assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
  Object.assign(wasm, { client: web, handle: reopened.handle });
  assert.equal(ok(await wasm.call({ op: 'status' })).member, members[0]);
  const retried = ok(await wasm.call({ op: 'send', sequence: 2, bytes: hex('second, ack lost') }));
  assert.equal(retried.operation.message_id, lost.operation.message_id);
  assert.equal(retried.operation.upload_pending, false);
  const afterRetry = (await peer.control('fault')).uploads;
  assert.ok(afterRetry.slice(before + 1).includes(uploads[before]), 'the retry uploads the identical ciphertext');
  messages = await received(native);
  assert.deepEqual(messages.map((m) => text(m.bytes)), ['hello from wasm', 'hello from native', 'second, ack lost']);
  assert.equal(messages.filter((m) => m.id === lost.operation.message_id).length, 1);

  // Retirement is permanent: a retired sequence is a replay.
  ok(await wasm.call({ op: 'retire_sends', through: 2 }));
  assert.equal((await wasm.call({ op: 'send', sequence: 2, bytes: hex('second, ack lost') })).value.error, 'retired_or_replayed');

  // Rolling back the endpoint database alone, or its witness alone, fails closed.
  const database = endpointFiles.get(`/coppice/endpoint.${slot('c1')}.sqlite`);
  const vault = endpointFiles.get('/coppice/vault.sqlite');
  const stale = { database: backup(database), vault: backup(vault) };
  ok(await wasm.call({ op: 'send', sequence: 3, bytes: hex('third') }));
  await web.stop();
  const current = { database: backup(database), vault: backup(vault) };
  const reopen = async () => {
    const instance = await browser.start({ routes: peerRoutes(peer) });
    const result = await instance.open('endpoint', slot('c1'), endpointConfig({ kind: 'existing' }));
    if (result.status === 0) ok(await instance.call(result.handle, { op: 'status' }));
    return { instance, result };
  };
  copyFileSync(stale.database, database);
  let attempt = await reopen();
  assert.notEqual(attempt.result.status, 0, 'a rolled-back endpoint database is refused');
  await attempt.instance.stop();
  copyFileSync(current.database, database);
  copyFileSync(stale.vault, vault);
  attempt = await reopen();
  assert.notEqual(attempt.result.status, 0, 'a rolled-back key provider is refused');
  await attempt.instance.stop();
  copyFileSync(current.vault, vault);
  attempt = await reopen();
  assert.equal(attempt.result.status, 0, JSON.stringify(attempt.result.value));
  await attempt.instance.stop();
  rmSync(browser.dir, { recursive: true, force: true });
});

test('a browser process killed during an upload resumes the same committed send', async () => {
  const browser = profile(module, 'killed');
  const { web, sides, members } = await joinGroup(browser, [slot('d1'), slot('d2')]);
  await web.stop();
  const native = sides[1];
  const draft = hex('sent while the tab closed');
  await peer.control('fault', { hold_next_put: true });
  const child = spawn(process.execPath, [new URL('./send-child.mjs', import.meta.url).pathname, wasmPath,
    browser.pool, browser.masterKey, peer.origin, peer.server, peer.setup.owner_route, peer.setup.owner_contact,
    slot('d1'), draft], { stdio: ['ignore', 'ignore', 'inherit'] });
  const exited = new Promise((resolve) => child.once('exit', resolve));
  let state;
  for (let i = 0; i < 600; i++) {
    state = await peer.control('fault');
    if (state.held) break;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.equal(state.held, true, 'the upload reached the delivery service');
  const held = state.uploads.at(-1);
  child.kill('SIGKILL');
  await exited;
  await peer.control('fault', { release: true });

  const resumed = await browser.start({ routes: peerRoutes(peer) });
  const opened = await resumed.open('endpoint', slot('d1'), endpointConfig({ kind: 'existing' }));
  assert.equal(opened.status, 0, JSON.stringify(opened.value));
  const pending = ok(await resumed.call(opened.handle, { op: 'send_operation', sequence: 1, bytes: draft })).operation;
  assert.ok(pending?.message_id, 'the ciphertext was committed before upload');
  const retried = ok(await resumed.call(opened.handle, { op: 'send', sequence: 1, bytes: draft }));
  assert.equal(retried.operation.message_id, pending.message_id);
  assert.equal(retried.operation.upload_pending, false);
  assert.ok((await peer.control('fault')).uploads.slice(state.uploads.length).includes(held), 'the retry uploads the identical ciphertext');
  const messages = await received(native);
  assert.equal(messages.filter((m) => m.id === pending.message_id).length, 1);
  assert.equal(messages.find((m) => m.id === pending.message_id).sender, members[0]);
  await resumed.stop();
  rmSync(browser.dir, { recursive: true, force: true });
});

test('a direct conversation binds each endpoint to its account device and stops after revocation', async () => {
  const browser = profile(module, 'direct');
  const seeds = ['31'.repeat(64), '32'.repeat(64)];
  const web = await browser.start({ routes: peerRoutes(peer) });
  const accounts = [];
  // Account 0 lives in the browser and account 1 in the native peer.
  const accountSides = [
    { open: (config) => web.open('account', slot('e1'), config), call: (h, c) => web.call(h, c) },
    { open: (config) => peer.request({ op: 'open', kind: 'account', slot: slot('e2'), config }),
      call: (h, c) => peer.request({ op: 'call', handle: h, command: c }) },
  ];
  for (const [i, side] of accountSides.entries()) {
    const opened = await side.open(accountConfig({ kind: 'create', seed: seeds[i] }));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    const { statement } = ok(await side.call(opened.handle, { op: 'enrollment', seed: seeds[i] }));
    ok(await side.call(opened.handle, { op: 'observe', statement }));
    accounts.push({ ...side, handle: opened.handle, id: opened.value.ok.account, statement });
  }
  await web.stop();
  const audience = { kind: 'direct', application, deployment, accounts: accounts.map((a) => a.id) };
  const { web: endpointWeb, sides } = await joinGroup(browser, [slot('e3'), slot('e4')], audience);
  // The joined browser restarted; reopen its account handle in the same instance.
  const reopened = await endpointWeb.open('account', slot('e1'), accountConfig({ kind: 'existing', account: accounts[0].id }));
  assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
  accounts[0].handle = reopened.handle;
  accounts[0].call = (h, c) => endpointWeb.call(h, c);
  const group = ok(await sides[0].call({ op: 'status' })).group;
  const members = [];
  for (const [i, side] of sides.entries()) {
    const offer = ok(await side.call({ op: 'join_request' })).offer;
    const { binding } = ok(await accounts[i].call(accounts[i].handle, { op: 'bind_group', statement: accounts[i].statement, group, offer }));
    members.push({ binding, offer });
  }
  // Each side checks the other's binding natively and in WebAssembly.
  for (const [i, member] of members.entries()) {
    const command = { op: 'verify_binding', context: context(accounts[i].id, accounts[i].statement), group, offer: member.offer, binding: member.binding };
    assert.equal(ok(await endpointWeb.identity(command)).device, ok(await peer.request({ op: 'identity', command })).device);
  }
  const authorization = { statements: accounts.map((a) => a.statement), members };
  assert.notEqual((await sides[0].call({ op: 'send', sequence: 1, bytes: hex('unauthorized') })).status, 0, 'a direct send needs current authorization');
  ok(await sides[0].call({ op: 'send', sequence: 1, bytes: hex('direct from wasm'), authorization }));
  ok(await sides[1].call({ op: 'send', sequence: 1, bytes: hex('direct from native'), authorization }));
  // Each side's own send is in its history at commit; the other's arrives on poll.
  assert.deepEqual((await received(sides[1])).map((m) => text(m.bytes)).sort(), ['direct from native', 'direct from wasm']);
  assert.deepEqual((await received(sides[0])).map((m) => text(m.bytes)).sort(), ['direct from native', 'direct from wasm']);

  // Explicit history consent, in both directions: the grant carries a private retrieval
  // request, and the recipient commits verified historical plaintext.
  for (const [from, to] of [[0, 1], [1, 0]]) {
    const era = ok(await sides[from].call({ op: 'status' })).era.sequence;
    const grant = ok(await sides[from].call({ op: 'grant_history', recipient: members[to].offer, first_era: era, last_era: era, authorization }));
    const accepted = ok(await sides[to].call({ op: 'accept_history', request: grant.request }));
    assert.ok(accepted.events.some((event) => event.kind === 'history_granted'));
    ok(await sides[to].call({ op: 'read_history', first_era: era, last_era: era }));
    const history = ok(await sides[to].call({ op: 'messages', after: 0, limit: 32 })).messages;
    assert.ok(history.some((m) => m.historical && text(m.bytes) === (from === 0 ? 'direct from wasm' : 'direct from native')));
  }

  // The browser's account revokes its device. Its next send with that roster is refused.
  const revoked = ok(await accounts[0].call(accounts[0].handle, { op: 'change_devices', seed: seeds[0], previous: accounts[0].statement, devices: [] })).statement;
  ok(await accounts[0].call(accounts[0].handle, { op: 'observe', statement: revoked }));
  const refused = await sides[0].call({ op: 'send', sequence: 2, bytes: hex('after revocation'),
    authorization: { statements: [revoked, accounts[1].statement], members } });
  assert.notEqual(refused.status, 0);
  ok(await sides[1].call({ op: 'observe_account', statement: revoked }));
  assert.notEqual((await sides[1].call({ op: 'send', sequence: 2, bytes: hex('to a revoked device'),
    authorization: { statements: [revoked, accounts[1].statement], members } })).status, 0);
  await endpointWeb.stop();
  rmSync(browser.dir, { recursive: true, force: true });
});

test('a WebAssembly owner approves a native member and reopens without recovery', async () => {
  const browser = profile(module, 'owner');
  const decisions = [];
  let allow = false;
  const authorize = (proposal) => {
    decisions.push(proposal);
    return allow;
  };
  // The browser's endpoints reach its owner in-process; only delivery uses the network.
  const routes = relayRoutes({ servers: { [peer.server]: peer.origin }, allowLoopbackHttp: true });
  let web = await browser.start({ routes, authorize });
  let owner = await web.open('owner', slot('91'), { version: 1, mode: { kind: 'create' } });
  assert.equal(owner.status, 0, JSON.stringify(owner.value));
  const initial = owner.value.ok;
  const setup = ok(await web.call(owner.handle, { op: 'group_setup' }));
  assert.equal((await peer.control('register', { delivery: setup.delivery })).registered, true);
  // The application forwards sealed governance from remote members into owner_rpc.
  const relay = http.createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', async () => {
      const reply = await web.ownerRpc(owner.handle, new Uint8Array(Buffer.concat(chunks)));
      if (reply.status !== 0) {
        response.writeHead(503).end();
        return;
      }
      const body = Buffer.from(reply.value.ok, 'hex');
      response.writeHead(200, { 'Content-Type': 'application/octet-stream', 'X-Quorum-Protocol': '2',
        'X-Coppice-Server': peer.label, 'Content-Length': body.length }).end(body);
    });
  });
  await new Promise((resolve) => relay.listen(0, '127.0.0.1', resolve));
  await peer.control('owner', { origin: `http://127.0.0.1:${relay.address().port}` });
  try {
    const create = { kind: 'create', bootstrap: setup.bootstrap, audience: { kind: 'group' } };
    const config = (mode, local) => ({ version: 1, mode, server: peer.server, owner_contact: initial.owner_contact,
      ...(local ? { local_owner: Number(owner.handle) } : {}) });
    const opened = await web.open('endpoint', slot('92'), config(create, true));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    const native = await peer.request({ op: 'open', kind: 'endpoint', slot: slot('93'), config: config(create, false) });
    assert.equal(native.status, 0, JSON.stringify(native.value));
    const sides = [
      { client: web, handle: opened.handle, call(command) {
        return this.client.call(this.handle, command);
      } },
      { call: (command) => peer.request({ op: 'call', handle: native.handle, command }) },
    ];
    const members = [];
    for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
    const plan = ok(await sides[0].call({ op: 'plan_inventory', members }));
    for (const publisher of plan.publishers) {
      const offers = [];
      for (const side of sides) offers.push(ok(await side.call({ op: 'join_request' })).offer);
      const publish = sides[members.indexOf(publisher)];
      const command = { op: 'provision_inventory', plan: plan.plan, offers, producer: members[0], tickets: 4 };
      let result;
      if (!allow) {
        // Without the application's decision the owner signs nothing; the exact work resumes.
        assert.notEqual((await publish.call(command)).status, 0);
        const denied = decisions.at(-1);
        assert.equal(denied.kind, 'inventory');
        assert.equal(denied.group, initial.group);
        allow = true;
        result = ok(await publish.call({ op: 'resume_inventory' }));
        assert.equal(decisions.at(-1).commitment, denied.commitment);
      } else {
        result = ok(await publish.call(command));
      }
      for (const d of result.deliveries) {
        const recipient = sides[members.indexOf(d.recipient)];
        if (d.private_item) ok(await recipient.call({ op: 'accept_enrollment', bytes: d.private_item }));
        else ok(await recipient.call({ op: 'accept_inventory', requests: [d.request] }));
      }
      for (const side of sides) ok(await side.call({ op: 'poll' }));
    }
    ok(await sides[0].call({ op: 'change_members', members, policy: { kind: 'all_retained' } }));
    assert.ok(decisions.some((d) => d.kind === 'membership' && d.group === initial.group));
    ok(await sides[1].call({ op: 'sync' }));
    ok(await sides[1].call({ op: 'send', sequence: 1, bytes: hex('to the browser owner') }));
    ok(await sides[0].call({ op: 'send', sequence: 1, bytes: hex('from the browser owner') }));
    assert.deepEqual((await received(sides[1])).map((m) => text(m.bytes)), ['to the browser owner', 'from the browser owner']);
    await web.stop();

    // Reload: the same owner reopens from protected storage; nothing is regenerated.
    web = await browser.start({ routes, authorize });
    owner = await web.open('owner', slot('91'), { version: 1, mode: { kind: 'existing' } });
    assert.equal(owner.status, 0, JSON.stringify(owner.value));
    assert.equal(owner.value.ok.owner_public_key, initial.owner_public_key);
    assert.equal(owner.value.ok.route, initial.route);
    assert.deepEqual(ok(await web.call(owner.handle, { op: 'group_setup' })), setup);
    const reopened = await web.open('endpoint', slot('92'), config({ kind: 'existing' }, true));
    assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
    Object.assign(sides[0], { client: web, handle: reopened.handle });
    ok(await sides[0].call({ op: 'send', sequence: 2, bytes: hex('after the owner reopened') }));
    assert.deepEqual((await received(sides[1])).map((m) => text(m.bytes)),
      ['to the browser owner', 'from the browser owner', 'after the owner reopened']);
    // A closed owner refuses further governance.
    ok(await web.close(owner.handle));
    assert.notEqual((await sides[1].call({ op: 'current_membership' })).status, 0);
    await web.stop();
  } finally {
    relay.close();
    rmSync(browser.dir, { recursive: true, force: true });
  }
});

/** Repeat a checked paged-history grant until its export is published. */
async function publishGrant(side, command, between = async () => {}) {
  let grant = null;
  for (let step = 0; step < 16; step++) {
    const work = ok(await side.call(command));
    if (grant) assert.equal(work.grant, grant, 'the export keeps its identity');
    if (!work.preparing) return work;
    assert.equal(work.request, undefined);
    grant = work.grant;
    await between(step);
  }
  throw new Error('the export never finished preparing');
}

test('archived history pages between WebAssembly and native source archives across reloads', async () => {
  const browser = profile(module, 'archive');
  let web = await browser.start({ routes: peerRoutes(peer) });
  const create = (archive) => ({ ...endpointConfig({ kind: 'create', bootstrap: peer.setup.bootstrap, audience: { kind: 'group' } }), source_archive: archive });
  const existing = (archive) => ({ ...endpointConfig({ kind: 'existing' }), source_archive: archive });
  const webSide = (slotId, archive) => ({ slot: slotId, archive, client: web, call(command) {
    return this.client.call(this.handle, command);
  } });
  const nativeSide = (handle) => ({ call: (command) => peer.request({ op: 'call', handle, command }) });
  // A browser source and a native source, and a later browser and native recipient.
  const w = webSide(slot('71'), true);
  const w2 = webSide(slot('72'), false);
  for (const side of [w, w2]) {
    const opened = await web.open('endpoint', side.slot, create(side.archive));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    side.handle = opened.handle;
  }
  const natives = [];
  for (const [slotId, archive] of [[slot('73'), true], [slot('74'), false]]) {
    const opened = await peer.request({ op: 'open', kind: 'endpoint', slot: slotId, config: create(archive) });
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    natives.push(nativeSide(opened.handle));
  }
  const [n, n2] = natives;
  const sides = [w, n, w2, n2];
  const members = [];
  for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
  const offers = [];
  for (const side of sides) offers.push(ok(await side.call({ op: 'join_request' })).offer);
  await provision(sides, members);
  const change = (roster, kind) => ({ op: 'change_members', members: roster, policy: { kind } });
  ok(await w.call(change(members.slice(0, 2), 'none')));
  ok(await n.call({ op: 'sync' }));
  ok(await w.call({ op: 'send', sequence: 1, bytes: hex('before retention') }));
  assert.equal(ok(await w.call({ op: 'archive_source' })).enabled, false);
  ok(await w.call(change(members.slice(0, 2), 'all_retained')));
  ok(await n.call({ op: 'sync' }));
  ok(await w.call({ op: 'send', sequence: 2, bytes: hex('retained by the browser') }));
  ok(await n.call({ op: 'poll' }));
  ok(await n.call({ op: 'send', sequence: 1, bytes: hex('retained by native') }));
  ok(await w.call({ op: 'poll' }));
  for (const source of [w, n]) {
    const archived = ok(await source.call({ op: 'archive_source', collect: true }));
    assert.equal(archived.enabled, true);
    assert.equal(archived.remaining, 0);
    assert.ok(archived.stored >= 1);
  }
  const era = ok(await w.call({ op: 'status' })).era.sequence;
  ok(await w.call(change(members, 'all_retained')));
  for (const side of [n, w2, n2]) ok(await side.call({ op: 'sync' }));
  assert.deepEqual(ok(await w2.call({ op: 'past_history_window' })).range, { first_era: 0, last_era: era });

  const grants = [
    // The browser source grants to the native recipient, reloading while the export prepares.
    { from: w, to: n2, offer: offers[3], reloadSource: true },
    // The native source grants to the browser recipient, which reloads while importing.
    { from: n, to: w2, offer: offers[2], reloadRecipient: true },
  ];
  const reload = async () => {
    await web.stop();
    web = await browser.start({ routes: peerRoutes(peer) });
    for (const side of [w, w2]) {
      const opened = await web.open('endpoint', side.slot, existing(side.archive));
      assert.equal(opened.status, 0, JSON.stringify(opened.value));
      Object.assign(side, { client: web, handle: opened.handle });
    }
  };
  for (const grant of grants) {
    const command = { op: 'grant_paged_history', sequence: 1, recipient: grant.offer, first_era: 0, last_era: era };
    const published = await publishGrant(grant.from, command, async (step) => {
      if (grant.reloadSource && step === 0) await reload();
    });
    const retry = ok(await grant.from.call(command));
    for (const field of ['grant', 'object', 'request']) assert.equal(retry[field], published[field]);
    const { report, ...invite } = published;
    ok(await grant.to.call({ op: 'accept_history', request: invite.request }));
    const accepted = ok(await grant.to.call({ ...invite, op: 'accept_paged_history' }));
    assert.ok(accepted.import.total >= 1);
    assert.equal(accepted.import.read, 0);
    if (grant.reloadRecipient) {
      await reload();
      assert.deepEqual(ok(await grant.to.call({ ...invite, op: 'accept_paged_history' })).import, accepted.import);
    }
    let page;
    for (let i = 0; i < 16; i++) {
      page = ok(await grant.to.call({ op: 'read_paged_history', grant: published.grant }));
      if (page.import.complete) break;
    }
    assert.equal(page.import.complete, true);
    assert.equal(page.import.read, page.import.total);
    const history = ok(await grant.to.call({ op: 'messages', after: 0, limit: 32 })).messages.filter((m) => m.historical);
    const bodies = history.map((m) => text(m.bytes)).sort();
    assert.deepEqual(bodies, ['retained by native', 'retained by the browser'], 'archived history arrives once, without unretained messages');
    assert.ok(history.every((m) => m.retained && m.original_id));
  }
  // The browser's source archive survives a reload and still holds its retained message.
  await reload();
  assert.ok(ok(await w.call({ op: 'archive_source' })).stored >= 1);
  await web.stop();
  rmSync(browser.dir, { recursive: true, force: true });
});
