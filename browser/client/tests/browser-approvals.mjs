// Owner approvals survive a leader handover: the leader seals them under the master key, and
// the tab that takes over continues with them. Runs two tabs of one origin in headless Chrome.
//
//   node tests/browser-approvals.mjs ../../build/browser/coppice-client.wasm [chrome executable]
import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { launchChrome } from './cdp.mjs';
import { servePages } from './pages.mjs';

const wasmPath = path.resolve(process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname);
const chrome = process.argv[3] ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

const run = (tab, fn, ...args) => tab.evaluate(`(${fn.toString()})(...${JSON.stringify(args)})`);
const role = (tab) => run(tab, () => coppice.role());

async function until(check, label, limit = 30_000) {
  const end = Date.now() + limit;
  for (;;) {
    const value = await check();
    if (value) return value;
    if (Date.now() > end) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

/** The worker's saved approvals, read in a page with the same master key. */
const saved = (tab, keyring = 'coppice-keyring') => run(tab, async (name) => {
  const storage = await import('/storage.mjs');
  return storage.indexedDbApprovals(storage.indexedDbMasterKeys(name), 'coppice-keyring-approvals').load();
}, keyring);

/** The sealed record's bytes as text, to show nothing is stored in the clear. */
const raw = (tab) => run(tab, () => new Promise((resolve, reject) => {
  const request = indexedDB.open('coppice-keyring-approvals', 1);
  request.onsuccess = () => {
    const get = request.result.transaction('state').objectStore('state').get('sealed');
    get.onsuccess = () => resolve(new TextDecoder('latin1').decode(get.result));
    get.onerror = () => reject(get.error);
  };
  request.onerror = () => reject(request.error);
}));

test('a new leader tab keeps the owner approvals the previous leader granted', async () => {
  // An unused loopback relay: this test never contacts a server.
  const routes = { servers: { ['ab'.repeat(32)]: 'http://127.0.0.1:9' }, allowLoopbackHttp: true };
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

    const first = { kind: 'membership', group: 'aa'.repeat(32), members: ['m1'], request: 'signed-once' };
    assert.equal(await run(tabs.A, (p) => coppice.approve(p), first), true);
    const intent = (proposal) => JSON.stringify({ ...proposal, request: undefined });
    assert.deepEqual((await saved(tabs.A)).approved, [intent(first)]);
    const sealed = await raw(tabs.A);
    assert.ok(sealed.length > 28 && !sealed.includes('membership') && !sealed.includes('signed-once'),
      'the approvals record must be sealed');
    assert.deepEqual(await saved(tabs.A, 'another-keyring'), { approved: [], awaiting: [] },
      'a different master key cannot read the approvals');

    // The leading tab closes; the follower takes over and continues with its approvals.
    await tabs.A.close();
    await until(async () => (await role(tabs.B)).role === 'leader', 'handover to B');
    const second = { kind: 'inventory', group: 'bb'.repeat(32), members: ['m2'], request: 'signed-twice' };
    assert.equal(await run(tabs.B, (p) => coppice.approve(p), second), true);
    assert.deepEqual((await saved(tabs.B)).approved, [intent(first), intent(second)],
      'the new leader kept the approval granted before the handover');
  } finally {
    await browser.close();
    pages.close();
  }
});
