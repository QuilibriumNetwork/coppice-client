// Run the client in headless Chrome: a dedicated worker with OPFS sync access handles, an
// IndexedDB master key and synchronous XMLHttpRequest, against the native peer. The page
// reloads itself once to prove persistence. Chrome resolves only loopback addresses.
//
//   node tests/browser.mjs ../../build/browser/coppice-client.wasm [chrome executable]
import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { rmSync } from 'node:fs';
import path from 'node:path';
import { CHROME_FLAGS } from './cdp.mjs';
import { servePages } from './pages.mjs';
import { scratch, startPeer, vector } from './helpers.mjs';

const wasmPath = path.resolve(process.argv[2] ?? new URL('../../../build/browser/coppice-client.wasm', import.meta.url).pathname);
const chrome = process.argv[3] ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

test('a dedicated worker in Chrome keeps an account and endpoint across a reload and recovers a send', async () => {
  const peer = await startPeer();
  const results = new Map();
  const waiting = new Map();
  const wait = (phase) => new Promise((resolve, reject) => {
    if (results.has(phase)) return resolve(results.get(phase));
    const timer = setTimeout(() => reject(new Error(`phase ${phase} timed out`)), 240_000);
    waiting.set(phase, (value) => {
      clearTimeout(timer);
      resolve(value);
    });
  });
  const pages = await servePages({
    wasmPath,
    config: () => ({ peer: { origin: peer.origin, server: peer.server, label: peer.label, setup: peer.setup }, vector, state: results.get('1') ?? null }),
    onResult: (result) => {
      results.set(result.phase, result);
      waiting.get(result.phase)?.(result);
    },
  });
  const profileDir = scratch('chrome');
  const browser = spawn(chrome, [...CHROME_FLAGS, `--user-data-dir=${profileDir}`, `${pages.origin}/tests/page.html?phase=1`],
    { stdio: 'ignore' });
  try {
    const first = await wait('1');
    assert.equal(first.error, undefined, first.error);
    assert.equal(first.storage, 'browser-sealed');
    assert.deepEqual(first.nativeSaw, ['from chrome']);
    assert.deepEqual(first.browserSaw, ['from chrome', 'to chrome']);
    const second = await wait('2');
    if (process.env.COPPICE_TEST_VERBOSE) console.log(JSON.stringify({ first, second }, null, 1));
    assert.equal(second.error, undefined, second.error);
    assert.equal(second.second, 'follower', 'a second worker follows the leader');
    assert.equal(second.forwarded, 0, 'and its requests reach the leader');
    assert.equal(second.device, first.device, 'the account device survives the reload');
    assert.equal(second.member, first.member, 'the endpoint survives the reload');
    assert.equal(second.retried.message_id, first.lost);
    assert.equal(second.retried.upload_pending, false);
    assert.deepEqual(second.nativeSaw.map(([body]) => body), ['from chrome', 'to chrome', 'ack lost in chrome']);
    assert.equal(second.nativeSaw.filter(([, id]) => id === first.lost).length, 1);
    assert.deepEqual(second.local, { local: 0, session: 0 }, 'nothing is written to web storage');
    assert.ok(second.databases.includes('coppice-keyring'));
    assert.ok(second.opfs >= 16);
  } finally {
    browser.kill();
    pages.close();
    peer.stop();
    await new Promise((resolve) => setTimeout(resolve, 500));
    rmSync(profileDir, { recursive: true, force: true });
  }
});
