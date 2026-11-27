// A Chrome page hosts its owner through a relay's kind-2 host channel: owner-host.mjs on the
// page, the worker's hostExchange over synchronous XHR, and CORS against the relay. A native
// member's governance reaches the page only through the relay, which is restarted once.
// The page is served over a throwaway self-signed certificate because the relay accepts
// only HTTPS web origins; the relay is a private instance that allows that origin.
//
//   node tests/browser-owner-host.mjs ../../build/browser/coppice-client.wasm [chrome executable]
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, rmSync } from 'node:fs';
import path from 'node:path';
import { launchChrome } from './cdp.mjs';
import { servePages } from './pages.mjs';
import { hex, ok, scratch, startPeer, text } from './helpers.mjs';
import { startRelay } from './relay.mjs';

const wasmPath = path.resolve(process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname);
const chrome = process.argv[3] ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const run = (tab, fn, ...args) => tab.evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);

async function until(check, label, limit = 60_000) {
  const end = Date.now() + limit;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

test('a Chrome page hosts its owner for a native member through a restarted relay', async () => {
  const certificates = scratch('tls');
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost', '-keyout', path.join(certificates, 'key.pem'), '-out', path.join(certificates, 'cert.pem')],
  { stdio: 'ignore' });
  let relay;
  const pages = await servePages({
    wasmPath,
    tls: { key: readFileSync(path.join(certificates, 'key.pem')), cert: readFileSync(path.join(certificates, 'cert.pem')) },
    config: () => ({ server: relay.server, deployment: relay.deployment,
      routes: { servers: { [relay.server]: relay.origin }, allowLoopbackHttp: true } }),
    routes: {
      '/svc/publish': async ({ account, statement }) => {
        await relay.accounts.publish(account, statement);
        return {};
      },
      '/svc/signed': ({ method, target, body, proof }) => relay.accounts.signed(method, target, Buffer.from(body, 'hex'), proof),
    },
  });
  relay = await startRelay({ origins: [pages.origin] });
  const peer = await startPeer(['--delivery', relay.origin, '--server', relay.server]);
  const browser = await launchChrome(chrome, ['--ignore-certificate-errors']);
  try {
    const tab = await browser.open(`${pages.origin}/tests/host-page.html`);
    await until(() => run(tab, () => typeof window.ready === 'object'), 'the page');
    const { owner, initial, bootstrap } = await run(tab, () => window.ready);
    await until(() => run(tab, () => window.registered > 0), 'the first registration');

    const config = (mode, local) => ({ version: 1, mode, server: relay.server, owner_contact: initial.owner_contact,
      ...(local ? { local_owner: owner } : {}) });
    const create = { kind: 'create', bootstrap, audience: { kind: 'group' } };
    const opened = await run(tab, (c) => coppice.open('endpoint', 'e3'.repeat(32), c), config(create, true));
    assert.equal(opened.status, 0, JSON.stringify(opened.value));
    await peer.control('owner', { origin: relay.origin, server: relay.server });
    const native = await peer.request({ op: 'open', kind: 'endpoint', slot: 'e4'.repeat(32), config: config(create, false) });
    assert.equal(native.status, 0, JSON.stringify(native.value));
    const sides = [
      { call: (command) => run(tab, (h, c) => coppice.call(h, c), opened.handle, command) },
      { call: (command) => peer.request({ op: 'call', handle: native.handle, command }) },
    ];
    const members = [];
    for (const side of sides) members.push(ok(await side.call({ op: 'status' })).member);
    // The owner signs nothing until the page approves the exact pending decision.
    const approve = async (kind) => {
      const pending = await run(tab, () => coppice.approvals());
      assert.ok(pending.length > 0 && pending.every((p) => p.kind === kind && p.group === initial.group), JSON.stringify(pending.map((p) => p.kind)));
      for (const proposal of pending) await run(tab, (p) => coppice.approve(p), proposal);
    };
    const consented = async (side, command, kind, resume) => {
      const first = await side.call(command);
      if (first.status === 0) return first.value.ok;
      assert.equal(first.value.error, 'unauthorized');
      await approve(kind);
      return ok(await side.call({ op: resume }));
    };
    const plan = ok(await sides[0].call({ op: 'plan_inventory', members }));
    for (const publisher of plan.publishers) {
      const offers = [];
      for (const side of sides) offers.push(ok(await side.call({ op: 'join_request' })).offer);
      const result = await consented(sides[members.indexOf(publisher)],
        { op: 'provision_inventory', plan: plan.plan, offers, producer: members[0], tickets: 4 }, 'inventory', 'resume_inventory');
      for (const d of result.deliveries) {
        const recipient = sides[members.indexOf(d.recipient)];
        if (d.private_item) ok(await recipient.call({ op: 'accept_enrollment', bytes: d.private_item }));
        else ok(await recipient.call({ op: 'accept_inventory', requests: [d.request] }));
      }
      for (const side of sides) ok(await side.call({ op: 'poll' }));
    }
    await consented(sides[0], { op: 'change_members', members, policy: { kind: 'all_retained' } }, 'membership', 'resume_change');
    ok(await sides[1].call({ op: 'sync' }));
    ok(await sides[1].call({ op: 'send', sequence: 1, bytes: hex('to the page owner') }));
    const read = async () => {
      ok(await sides[0].call({ op: 'poll' }));
      return ok(await sides[0].call({ op: 'messages', after: 0, limit: 32 })).messages.map((m) => text(m.bytes));
    };
    assert.deepEqual(await read(), ['to the page owner']);

    const before = await run(tab, () => window.registered);
    await relay.restart();
    await until(async () => (await run(tab, () => window.registered)) > before, 're-registration after the restart');
    await until(async () => (await sides[1].call({ op: 'current_membership' })).status === 0, 'governance after the restart');
    ok(await sides[1].call({ op: 'send', sequence: 2, bytes: hex('after the relay restarted') }));
    assert.deepEqual(await read(), ['to the page owner', 'after the relay restarted']);
    assert.deepEqual(await run(tab, () => [localStorage.length, sessionStorage.length]), [0, 0]);
  } finally {
    await browser.close();
    pages.close();
    peer.stop();
    await relay.close();
    rmSync(certificates, { recursive: true, force: true });
  }
});
