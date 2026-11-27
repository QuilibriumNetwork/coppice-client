// Runs in headless Chrome from tests/browser.mjs (served as /tests/page.html). Phase 1 creates an account and an endpoint
// in a dedicated worker, converses with the native peer and loses one upload
// acknowledgment. Phase 2 is a page reload: it reopens both from OPFS and IndexedDB, checks
// that a second worker follows the leader instead of opening the storage, and retries the send.
import { connectCoppiceWorker } from '../connect.mjs';

const phase = new URLSearchParams(location.search).get('phase') ?? '1';
const config = await (await fetch('/config')).json();
const { peer, vector, state } = config;
const report = (body) => fetch('/result', { method: 'POST', body: JSON.stringify({ phase, ...body }) });
const hex = (value) => Array.from(new TextEncoder().encode(value), (b) => b.toString(16).padStart(2, '0')).join('');
const text = (value) => new TextDecoder().decode(new Uint8Array(value.match(/../g).map((b) => parseInt(b, 16))));
const ok = (reply) => {
  if (reply?.status !== 0) throw new Error(`coppice_${reply?.value?.error ?? 'failed'}`);
  return reply.value.ok;
};
const check = (condition, message) => {
  if (!condition) throw new Error(message);
};
const native = async (request) => (await fetch(`${peer.origin}/test/request`, { method: 'POST', body: JSON.stringify(request) })).json();
const fault = async (body) => (await fetch(`${peer.origin}/test/fault`, { method: 'POST', body: JSON.stringify(body) })).json();
const routes = {
  servers: { [peer.server]: peer.origin, [peer.label]: peer.origin },
  owners: { [peer.setup.owner_route]: peer.label },
  allowLoopbackHttp: true,
};
const worker = () => connectCoppiceWorker(new Worker(new URL('../worker.mjs', import.meta.url), { type: 'module' }));
const deployment = '42'.repeat(32);
const account = (mode) => ({ version: 1, application: vector.application, deployment, mode });
const endpoint = (mode) => ({ version: 1, mode, server: peer.server, owner_contact: peer.setup.owner_contact });
const slots = { account: 'a7'.repeat(32), endpoint: 'b7'.repeat(32), native: 'c7'.repeat(32) };

async function phaseOne() {
  const web = worker();
  await web.start({ wasmUrl: '/build/coppice-client.wasm', routes });
  const caps = ok(await web.capabilities());
  const derived = ok(await web.identity({ op: 'derive', application: vector.application, seed: vector.bip39_seed }));
  check(derived.account === vector.account_id && derived.public_key === vector.public_key, 'derived root');
  const opened = await web.open('account', slots.account, account({ kind: 'create', seed: vector.bip39_seed }));
  const handle = opened.handle;
  const { statement } = ok(await web.call(handle, { op: 'enrollment', seed: vector.bip39_seed }));
  ok(await web.call(handle, { op: 'observe', statement }));
  const verified = ok(await native({ op: 'identity', command: { op: 'verify_statement', context: { application: vector.application, deployment, account: vector.account_id, statement } } }));
  check(verified.devices[0].id === opened.value.ok.device_id, 'native verifies the browser device');

  const create = { kind: 'create', bootstrap: peer.setup.bootstrap, audience: { kind: 'group' } };
  const w = await web.open('endpoint', slots.endpoint, endpoint(create));
  const n = await native({ op: 'open', kind: 'endpoint', slot: slots.native, config: endpoint(create) });
  check(w.status === 0 && n.status === 0, 'endpoints open');
  const sides = [(c) => web.call(w.handle, c), (c) => native({ op: 'call', handle: n.handle, command: c })];
  const members = [];
  for (const side of sides) members.push(ok(await side({ op: 'status' })).member);
  const plan = ok(await sides[0]({ op: 'plan_inventory', members }));
  for (const publisher of plan.publishers) {
    const offers = [];
    for (const side of sides) offers.push(ok(await side({ op: 'join_request' })).offer);
    const result = ok(await sides[members.indexOf(publisher)]({ op: 'provision_inventory', plan: plan.plan, offers, producer: members[0], tickets: 4 }));
    for (const d of result.deliveries) ok(await sides[members.indexOf(d.recipient)]({ op: 'accept_enrollment', bytes: d.private_item }));
    for (const side of sides) ok(await side({ op: 'poll' }));
  }
  ok(await sides[0]({ op: 'change_members', members, policy: { kind: 'all_retained' } }));
  ok(await sides[1]({ op: 'sync' }));
  ok(await sides[0]({ op: 'send', sequence: 1, bytes: hex('from chrome') }));
  ok(await sides[1]({ op: 'poll' }));
  const nativeSaw = ok(await sides[1]({ op: 'messages', after: 0, limit: 32 })).messages.map((m) => text(m.bytes));
  ok(await sides[1]({ op: 'send', sequence: 1, bytes: hex('to chrome') }));
  ok(await sides[0]({ op: 'poll' }));
  const browserSaw = ok(await sides[0]({ op: 'messages', after: 0, limit: 32 })).messages.map((m) => text(m.bytes));
  await fault({ lose_next_put: true });
  const lost = ok(await sides[0]({ op: 'send', sequence: 2, bytes: hex('ack lost in chrome') }));
  check(lost.upload_ok === false && lost.operation.upload_pending, 'the acknowledgment was lost');
  await report({ storage: caps.storage, device: opened.value.ok.device_id, member: members[0], nativeHandle: n.handle,
    lost: lost.operation.message_id, nativeSaw, browserSaw });
  location.replace('?phase=2');
}

async function phaseTwo() {
  const web = worker();
  await web.start({ wasmUrl: '/build/coppice-client.wasm', routes });
  // Another worker in this origin forwards to the leader instead of opening the storage.
  const follower = worker();
  const second = (await follower.start({ wasmUrl: '/build/coppice-client.wasm', routes })).role;
  const forwarded = (await follower.capabilities()).status;
  const opened = await web.open('account', slots.account, account({ kind: 'existing', account: vector.account_id }));
  const reopened = await web.open('endpoint', slots.endpoint, endpoint({ kind: 'existing' }));
  const member = ok(await web.call(reopened.handle, { op: 'status' })).member;
  const retried = ok(await web.call(reopened.handle, { op: 'send', sequence: 2, bytes: hex('ack lost in chrome') }));
  const n = (c) => native({ op: 'call', handle: state.nativeHandle, command: c });
  ok(await n({ op: 'poll' }));
  const nativeSaw = ok(await n({ op: 'messages', after: 0, limit: 32 })).messages;
  const local = { local: localStorage.length, session: sessionStorage.length };
  const databases = (await indexedDB.databases()).map((d) => d.name);
  await report({
    second, forwarded, device: opened.value?.ok?.device_id, member, retried: retried.operation,
    nativeSaw: nativeSaw.map((m) => [text(m.bytes), m.id]), local, databases,
    opfs: await (async () => {
      const names = [];
      for await (const [name] of (await (await navigator.storage.getDirectory()).getDirectoryHandle('coppice')).entries()) names.push(name);
      return names.length;
    })(),
  });
}

try {
  if (phase === '1') await phaseOne();
  else await phaseTwo();
} catch (error) {
  await report({ error: String(error?.message ?? error) });
}
