// Several tabs of one origin in headless Chrome. One tab's worker leads and holds the
// storage; the others forward to it. Closing the leading tab hands over to a follower, which
// reopens storage; a send in flight at handover fails clearly and its retry delivers once.
//
//   node tests/browser-tabs.mjs ../../build/browser/coppice-client.wasm [chrome executable]
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { launchChrome } from './cdp.mjs';
import { servePages } from './pages.mjs';
import { ok, provision, startPeer, text, vector } from './helpers.mjs';

const wasmPath = path.resolve(process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname);
const chrome = process.argv[3] ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const deployment = '42'.repeat(32);

/** Run `fn` in a tab with JSON arguments; it sees the page's globals. */
const run = (tab, fn, ...args) => tab.evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);
const role = (tab) => run(tab, () => coppice.role());
const call = (tab, handle, command) => run(tab, (h, c) => coppice.call(h, c), handle, command);

async function until(check, label, limit = 30_000) {
  const end = Date.now() + limit;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

test('tabs share one leader, hand over when it closes and never run an interrupted send twice', async () => {
  const peer = await startPeer();
  const routes = {
    servers: { [peer.server]: peer.origin, [peer.label]: peer.origin },
    owners: { [peer.setup.owner_route]: peer.label },
    allowLoopbackHttp: true,
  };
  const pages = await servePages({ wasmPath, config: () => ({ routes }) });
  const browser = await launchChrome(chrome);
  const tabs = {};
  const openTab = async (name) => {
    tabs[name] = await browser.open(`${pages.origin}/tests/tab-page.html`);
    await until(() => run(tabs[name], () => typeof window.started === 'object'), `tab ${name}`);
    return run(tabs[name], () => window.started);
  };
  try {
    assert.deepEqual(await openTab('A'), { role: 'leader' });
    assert.deepEqual(await openTab('B'), { role: 'follower' });
    assert.deepEqual(await openTab('C'), { role: 'follower' });
    assert.deepEqual(await role(tabs.B), { role: 'follower', leader: 'other' });

    // A follower creates an account through the leader and receives native-verifiable proofs.
    const accountConfig = (mode) => ({ version: 1, application: vector.application, deployment, mode });
    const account = await run(tabs.B, (config) => coppice.open('account', 'a8'.repeat(32), config),
      accountConfig({ kind: 'create', seed: vector.bip39_seed }));
    assert.equal(account.status, 0, JSON.stringify(account.value));
    const { statement } = ok(await call(tabs.B, account.handle, { op: 'enrollment', seed: vector.bip39_seed }));
    ok(await call(tabs.B, account.handle, { op: 'observe', statement }));
    const verify = { op: 'verify_statement', context: { application: vector.application, deployment, account: vector.account_id, statement } };
    assert.deepEqual(ok(await run(tabs.C, (command) => coppice.identity(command), verify)),
      ok(await peer.request({ op: 'identity', command: verify })));

    // The follower joins a group with the native peer and sends.
    const endpoint = (mode) => ({ version: 1, mode, server: peer.server, owner_contact: peer.setup.owner_contact });
    const create = { kind: 'create', bootstrap: peer.setup.bootstrap, audience: { kind: 'group' } };
    const opened = await run(tabs.B, (config) => coppice.open('endpoint', 'b8'.repeat(32), config), endpoint(create));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    const native = await peer.request({ op: 'open', kind: 'endpoint', slot: 'c8'.repeat(32), config: endpoint(create) });
    const sides = [
      { handle: opened.handle, call(command) {
        return call(tabs.B, this.handle, command);
      } },
      { call: (command) => peer.request({ op: 'call', handle: native.handle, command }) },
    ];
    const members = [];
    for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
    await provision(sides, members);
    ok(await sides[0].call({ op: 'change_members', members, policy: { kind: 'all_retained' } }));
    ok(await sides[1].call({ op: 'sync' }));
    ok(await sides[0].call({ op: 'send', sequence: 1, bytes: Buffer.from('from a follower tab').toString('hex') }));
    // Handles belong to the origin: another tab can use the same handle.
    assert.ok((await run(tabs.C, () => coppice.handles())).includes(opened.handle));
    assert.equal(ok(await call(tabs.C, opened.handle, { op: 'status' })).member, members[0]);

    // A send is in flight at the leader, its upload held by the service, when the leading tab closes.
    await peer.control('fault', { hold_next_put: true });
    const draft = Buffer.from('in flight at handover').toString('hex');
    await run(tabs.B, (h, bytes) => {
      window.inflight = coppice.call(h, { op: 'send', sequence: 2, bytes }).then((value) => ({ value }), (error) => ({ error: error.message }));
    }, opened.handle, draft);
    await until(async () => (await peer.control('fault')).held, 'the held upload');
    await tabs.A.close();
    delete tabs.A;
    assert.deepEqual(await run(tabs.B, () => window.inflight), { error: 'coppice_leader_changed' });
    await peer.control('fault', { release: true });
    const roles = await until(async () => {
      const seen = [await role(tabs.B), await role(tabs.C)];
      return seen.some((r) => r.role === 'leader') && seen.every((r) => r.leader) ? seen : null;
    }, 'a new leader');
    assert.equal(roles.filter((r) => r.role === 'leader').length, 1);
    assert.deepEqual(roles.map((r) => r.role), ['leader', 'follower'], 'the first queued tab takes over');

    // Old-term handles are closed; reopened state resumes the committed send exactly once.
    assert.equal((await call(tabs.C, opened.handle, { op: 'status' })).status, 2);
    const reopened = await run(tabs.C, (config) => coppice.open('endpoint', 'b8'.repeat(32), config), endpoint({ kind: 'existing' }));
    assert.equal(reopened.status, 0, JSON.stringify(reopened.value));
    assert.notEqual(reopened.handle, opened.handle);
    const committed = ok(await call(tabs.C, reopened.handle, { op: 'send_operation', sequence: 2, bytes: draft })).operation;
    assert.ok(committed?.message_id, 'the old leader committed the ciphertext before uploading');
    const retried = ok(await call(tabs.C, reopened.handle, { op: 'send', sequence: 2, bytes: draft }));
    assert.equal(retried.operation.message_id, committed.message_id);
    assert.equal(retried.operation.upload_pending, false);
    ok(await sides[1].call({ op: 'poll' }));
    const received = ok(await sides[1].call({ op: 'messages', after: 0, limit: 32 })).messages;
    assert.deepEqual(received.map((m) => text(m.bytes)), ['from a follower tab', 'in flight at handover']);
    assert.equal(received.filter((m) => m.id === committed.message_id).length, 1);

    // A closing follower's handles are released, so another tab can open the same slot.
    const accountAgain = await run(tabs.C, (config) => coppice.open('account', 'a8'.repeat(32), config),
      accountConfig({ kind: 'existing', account: vector.account_id }));
    assert.equal(accountAgain.status, 0, JSON.stringify(accountAgain.value));
    assert.equal(accountAgain.value.ok.device_id, account.value.ok.device_id);
    assert.deepEqual(await openTab('D'), { role: 'follower' });
    const blocked = await run(tabs.D, (config) => coppice.open('account', 'a8'.repeat(32), config),
      accountConfig({ kind: 'existing', account: vector.account_id }));
    assert.notEqual(blocked.status, 0, 'the account is open in tab C');
    await tabs.C.close();
    delete tabs.C;
    const freed = await until(async () => {
      const result = await run(tabs.D, (config) => coppice.open('account', 'a8'.repeat(32), config),
        accountConfig({ kind: 'existing', account: vector.account_id }));
      return result.status === 0 ? result : null;
    }, 'the closed tab to release its handle');
    assert.equal(freed.value.ok.device_id, account.value.ok.device_id);

    for (const tab of Object.values(tabs)) {
      assert.deepEqual(await run(tab, () => [localStorage.length, sessionStorage.length]), [0, 0]);
    }
  } finally {
    await browser.close();
    pages.close();
    peer.stop();
  }
});
