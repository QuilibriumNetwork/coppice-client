// Host a browser-held owner through a delivery relay's kind-2 host channel, as the native
// apps do, while a native member's governance reaches it through the relay.
//
//   node tests/owner-host.mjs ../../build/browser/coppice-client.wasm [dev-server state directory]
//
// The first test runs a private relay instance and restarts it, which forgets every owner
// lease. The second uses the running local development stack: accounts, the group admission
// and the owner-host lease go through its Quorum API with account request proofs, exactly
// as the native apps register them; it is skipped when the stack is not running.
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { atomicsTransport } from '../atomics.mjs';
import { relayRoutes } from '../transport.mjs';
import { OwnerHost } from '../owner-host.mjs';
import { hex, ok, profile, provision, startPeer, text } from './helpers.mjs';
import { startRelay } from './relay.mjs';

const wasmPath = path.resolve(process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname);
const state = path.resolve(process.argv[3] ?? new URL('../../../../quorum-native/build/dev-server', import.meta.url).pathname);
const ca = path.join(state, 'tls/ca.pem');
if (!process.env.NODE_EXTRA_CA_CERTS && existsSync(ca)) {
  // Node reads extra trust anchors only at startup; trust the stack's throwaway CA.
  const run = spawnSync(process.execPath, [...process.execArgv, process.argv[1], wasmPath, state],
    { stdio: 'inherit', env: { ...process.env, NODE_EXTRA_CA_CERTS: ca } });
  process.exit(run.status ?? 1);
}
const module = await WebAssembly.compile(readFileSync(wasmPath));
const randomHex = (n) => Array.from(crypto.getRandomValues(new Uint8Array(n)), (b) => b.toString(16).padStart(2, '0')).join('');
const encode = (value) => new TextEncoder().encode(JSON.stringify(value));
const now = () => Math.floor(Date.now() / 1000);

async function until(check, label, limit = 60_000) {
  const end = Date.now() + limit;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

/** The Quorum API's account routes: statements, then requests with an account proof. */
function quorumApi(origin) {
  return {
    async publish(account, statement) {
      const response = await fetch(`${origin}/v2/accounts/${account}`, {
        method: 'PUT', body: JSON.stringify(statement), headers: { 'Content-Type': 'application/json', 'X-Quorum-Protocol': '2' },
      });
      if (!response.ok) throw new Error(`statement rejected: ${response.status} ${await response.text()}`);
    },
    async signed(method, target, body, proof) {
      const response = await fetch(`${origin}${target}`, {
        method, body, headers: { 'Content-Type': 'application/json', 'X-Quorum-Protocol': '2', 'X-Quorum-Proof': JSON.stringify(proof) },
      });
      if (!response.ok) throw new Error(`account request rejected: ${response.status} ${await response.text()}`);
      return response.json();
    },
  };
}

/** A browser account owns a group's owner and hosts it; a native endpoint joins through the relay. */
async function hostedOwner({ relay, deliveryOrigin, peerDelivery, accounts, restart }) {
  const peer = await startPeer(['--delivery', peerDelivery, '--server', relay.server]);
  const browser = profile(module, 'owner-host');
  const transport = await atomicsTransport(relayRoutes({ servers: { [relay.server]: deliveryOrigin }, allowLoopbackHttp: true }));
  const web = await browser.start({ transport, authorize: () => true });
  const abort = new AbortController();
  let host;
  let running;
  try {
    const seed = randomHex(64);
    const account = await web.open('account', 'd1'.repeat(32), {
      version: 1, application: 'quorum.account.v2', deployment: relay.deployment, mode: { kind: 'create', seed },
    });
    assert.equal(account.status, 0, JSON.stringify(account.value));
    const { account: accountId, device_id: device } = account.value.ok;
    const { statement } = ok(await web.call(account.handle, { op: 'enrollment', seed }));
    ok(await web.call(account.handle, { op: 'observe', statement }));
    await accounts.publish(accountId, statement);
    const sign = async (method, target, body) => ok(await web.accountRequest(account.handle,
      { statement, method, target, timestamp: now() }, body)).proof;

    const owner = await web.open('owner', 'd2'.repeat(32), { version: 1, mode: { kind: 'create' } });
    assert.equal(owner.status, 0, JSON.stringify(owner.value));
    const initial = owner.value.ok;
    const setup = ok(await web.call(owner.handle, { op: 'group_setup' }));
    const admission = `/v2/messaging/groups/${initial.group}`;
    const body = encode({ version: 1, server: relay.server, delivery: setup.delivery });
    await accounts.signed('PUT', admission, body, await sign('PUT', admission, body));

    let registered = 0;
    host = new OwnerHost({
      client: web,
      exchange: async (route, bytes) => transport(2, route, bytes),
      server: relay.server,
      lease: async () => ({ deployment: relay.deployment, account: accountId, device }),
      async register(registration) {
        const bytes = encode(registration);
        const reply = await accounts.signed('POST', '/v2/messaging/owner-host', bytes, await sign('POST', '/v2/messaging/owner-host', bytes));
        assert.equal(reply.account, accountId);
        assert.equal(reply.device, device);
        registered++;
        return reply.result;
      },
      sources: async () => [{ group: initial.group, route: initial.route, server: relay.server, owner: owner.handle }],
    });
    running = host.run({ signal: abort.signal, idle: 100 });
    await until(() => registered > 0, 'the first registration');

    const config = (mode, local) => ({ version: 1, mode, server: relay.server, owner_contact: initial.owner_contact,
      ...(local ? { local_owner: Number(owner.handle) } : {}) });
    const create = { kind: 'create', bootstrap: setup.bootstrap, audience: { kind: 'group' } };
    const opened = await web.open('endpoint', 'd3'.repeat(32), config(create, true));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    // The native member reaches the owner only through the relay's owner route.
    await peer.control('owner', { origin: peerDelivery, server: relay.server });
    const native = await peer.request({ op: 'open', kind: 'endpoint', slot: 'd4'.repeat(32), config: config(create, false) });
    assert.equal(native.status, 0, JSON.stringify(native.value));
    const sides = [
      { call: (command) => web.call(opened.handle, command) },
      { call: (command) => peer.request({ op: 'call', handle: native.handle, command }) },
    ];
    const members = [];
    for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
    await provision(sides, members);
    ok(await sides[0].call({ op: 'change_members', members, policy: { kind: 'all_retained' } }));
    ok(await sides[1].call({ op: 'sync' }));
    ok(await sides[1].call({ op: 'send', sequence: 1, bytes: hex('through the relay to a browser owner') }));
    ok(await sides[0].call({ op: 'poll' }));
    const seen = ok(await sides[0].call({ op: 'messages', after: 0, limit: 32 })).messages.map((m) => text(m.bytes));
    assert.deepEqual(seen, ['through the relay to a browser owner']);

    if (restart) {
      // A restarted relay has forgotten the lease. The host learns that from its next poll
      // and registers again; governance resumes through the new registration.
      const before = registered;
      await relay.restart();
      await until(() => registered > before, 're-registration after the relay restart');
      const membership = await until(async () => {
        const reply = await sides[1].call({ op: 'current_membership' });
        return reply.status === 0 ? reply : null;
      }, 'governance after the restart');
      assert.equal(membership.status, 0);
      ok(await sides[1].call({ op: 'send', sequence: 2, bytes: hex('after the relay restarted') }));
      ok(await sides[0].call({ op: 'poll' }));
      assert.deepEqual(ok(await sides[0].call({ op: 'messages', after: 0, limit: 32 })).messages.map((m) => text(m.bytes)),
        ['through the relay to a browser owner', 'after the relay restarted']);
    }
    return { registered };
  } finally {
    abort.abort();
    await running;
    host?.close();
    await web.stop();
    peer.stop();
    rmSync(browser.dir, { recursive: true, force: true });
  }
}

test('a browser owner hosted through a restarted private relay re-registers and keeps serving', async () => {
  const relay = await startRelay();
  try {
    const { registered } = await hostedOwner({ relay, deliveryOrigin: relay.origin, peerDelivery: relay.origin, accounts: relay.accounts, restart: true });
    assert.ok(registered >= 2);
  } finally {
    await relay.close();
  }
});

test('a browser owner hosted through the local development relay serves a native member', { skip: !process.env.NODE_EXTRA_CA_CERTS && 'no development stack' }, async () => {
  const release = await (await fetch('https://localhost:8443/dev/coppice-release.json')).json();
  const delivery = JSON.parse(readFileSync(path.join(state, 'delivery/config.json'), 'utf8'));
  const relay = { server: release.server_identity, deployment: release.cutover_id };
  await hostedOwner({ relay, deliveryOrigin: release.delivery_url, peerDelivery: `http://${delivery.http_listen}`,
    accounts: quorumApi(release.application_origin), restart: false });
});
