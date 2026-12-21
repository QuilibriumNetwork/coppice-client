// Dedicated-worker entry for the Coppice browser client. Load it from every tab with
// `new Worker(new URL('./worker.mjs', import.meta.url), { type: 'module' })` and talk to it
// through connect.mjs.
//
// Every tab of the origin is usable at once. The workers elect one leader with a Web Lock;
// only the leader opens the OPFS storage (sync access handles are exclusive) and runs the
// SDK, with an IndexedDB master key and synchronous delivery. Followers forward requests to
// the leader over a same-origin BroadcastChannel and get the same `{status, value}` replies.
// Only requests and replies cross the channel; storage keys never leave the leader.
//
// When the leader's tab closes, its lock is released and the next queued worker takes over
// and opens the storage again, which recovers exactly as after a killed process. A request
// that was in flight at the old leader fails with `coppice_leader_changed` and is never sent
// again: retry it explicitly, as after any ambiguous result (sends are idempotent by
// sequence). Handles are tokens of one leadership term, so a stale handle reports `closed`
// instead of reaching a different handle. A leader closes the handles a tab opened when that
// tab goes away.
import { openCoppiceClient } from './coppice-client.mjs';
import { SyncFilePool, indexedDbApprovals, indexedDbMasterKeys, opfsBackend } from './storage.mjs';
import { relayRoutes, xhrTransport } from './transport.mjs';

const SDK_METHODS = new Set(['request', 'capabilities', 'probe', 'identity', 'open', 'call', 'accountRequest', 'ownerRpc', 'close']);
const tab = crypto.randomUUID();
let options = null;
let role = 'stopped';
let channel = null;
let client = null; // leader only
let exchange = null; // leader only: the synchronous delivery transport
let term = null; // leader only: this leadership term's handle prefix
let stopping = null;
let takeover = null;
let leader = null; // { id, term } as announced
let leaderReady = null;
let announceLeader = () => {};
const pending = new Map(); // follower requests awaiting a reply
let nextRequest = 1;
const owners = new Map(); // raw handle -> tab that opened it
const watched = new Set();
// Owner proposals approved after a page's own consent flow, and the denied proposals
// awaiting that review (both bounded). The leader keeps them sealed under the master key, so
// the tab that takes over after a handover continues with them. An approval binds every
// field of the decision except its signed `request` bytes: a retried membership proposal is
// signed again, and Falcon signatures are randomized.
const approved = new Set();
const awaiting = new Map();
const intent = (proposal) => JSON.stringify({ ...proposal, request: undefined });
let approvalStore = null;
let saving = Promise.resolve();

/** Save the current approvals in order; a failed save is retried with the next change. */
function persistApprovals() {
  const store = approvalStore;
  if (!store) return saving;
  const state = { approved: [...approved], awaiting: [...awaiting.values()] };
  saving = saving.then(() => store.save(state)).catch(() => undefined);
  return saving;
}

function decide(proposal) {
  const key = intent(proposal);
  if (approved.has(key)) return true;
  if (awaiting.size < 32 && !awaiting.has(key)) {
    awaiting.set(key, proposal);
    persistApprovals();
  }
  return false;
}

const codeOf = (error) => (/^coppice_[a-z_]+$/.test(error?.message ?? '') ? error.message : 'coppice_worker_failed');
const closed = () => ({ status: 2, value: { error: 'closed' } });

function resetLeaderWait() {
  leaderReady = new Promise((resolve) => {
    announceLeader = resolve;
  });
}

function failPending(except) {
  for (const [id, entry] of pending) {
    if (entry.leader !== except) {
      pending.delete(id);
      entry.reject(new Error('coppice_leader_changed'));
    }
  }
}

function adopt(announced) {
  if (leader?.id === announced.id && leader.term === announced.term) return;
  failPending(announced.id);
  leader = announced;
  announceLeader();
}

// ---- Leader --------------------------------------------------------------------------

async function openStorage() {
  // Right after a handover the previous worker's handles can take a moment to close.
  for (let attempt = 0; ; attempt++) {
    try {
      return await SyncFilePool.open(await opfsBackend(options.directory ?? 'coppice'));
    } catch (error) {
      if (error?.message !== 'coppice_storage_busy' || attempt >= 50) throw error;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
}

async function lead() {
  // Holding the storage lock proves the previous leader is gone: its replies will never come.
  role = 'electing';
  failPending(null);
  leader = null;
  resetLeaderWait();
  const module = await WebAssembly.compileStreaming(fetch(options.wasmUrl, { credentials: 'same-origin', cache: 'no-store' }));
  const pool = await openStorage();
  try {
    const table = relayRoutes(options.routes);
    exchange = options.transport === 'atomics'
      ? await (await import('./atomics.mjs')).atomicsTransport(table)
      : xhrTransport(table);
    const masterKeys = indexedDbMasterKeys(options.keyring ?? 'coppice-keyring');
    client = await openCoppiceClient({ module, pool, masterKeys, transport: exchange, authorize: decide });
    // Continue with the approvals and reviews the previous leader saved.
    approvalStore = indexedDbApprovals(masterKeys, `${options.keyring ?? 'coppice-keyring'}-approvals`);
    const saved = await approvalStore.load();
    approved.clear();
    awaiting.clear();
    for (const key of saved.approved) approved.add(key);
    for (const proposal of saved.awaiting) awaiting.set(intent(proposal), proposal);
  } catch (error) {
    // Release the exclusive handles so another tab can try.
    pool.close();
    exchange?.close?.();
    exchange = null;
    throw error;
  }
  term = Array.from(crypto.getRandomValues(new Uint8Array(8)), (b) => b.toString(16).padStart(2, '0')).join('');
  owners.clear();
  role = 'leader';
  adopt({ id: tab, term });
  channel.postMessage({ t: 'leader', id: tab, term });
}

/** A handle token of this term, or undefined for any other value. */
function raw(token) {
  if (typeof token !== 'string') return undefined;
  const [prefix, handle] = token.split('.');
  return prefix === term && /^[1-9][0-9]*$/.test(handle ?? '') ? handle : undefined;
}

function watch(from) {
  if (from === tab || watched.has(from)) return;
  watched.add(from);
  // This lock is free only once the tab's worker is gone; then release its handles.
  navigator.locks.request(`coppice:tab:${options.directory ?? 'coppice'}:${from}`, async () => {
    watched.delete(from);
    for (const [handle, owner] of [...owners]) {
      if (owner === from && client) {
        owners.delete(handle);
        await client.close(handle).catch(() => undefined);
      }
    }
  });
}

async function serve(method, args, from) {
  if (role !== 'leader' || !client) throw new Error('coppice_leader_changed');
  watch(from);
  if (method === 'approve') {
    const key = intent(args[0]);
    approved.delete(key);
    approved.add(key);
    while (approved.size > 256) approved.delete(approved.values().next().value);
    awaiting.delete(key);
    await persistApprovals();
    return true;
  }
  if (method === 'approvals') return [...awaiting.values()];
  if (method === 'handles') {
    return [...owners.keys()].map((handle) => `${term}.${handle}`);
  }
  if (method === 'hostExchange') {
    // Owner hosting only: one kind-2 frame to a pinned relay, as owner-host.mjs sends it.
    const [route, bytes] = args;
    if (!(route instanceof Uint8Array) || route.length !== 32 || !(bytes instanceof Uint8Array)) throw new Error('coppice_malformed');
    return exchange(2, route, bytes);
  }
  if (!SDK_METHODS.has(method)) throw new Error('coppice_malformed');
  let request = method === 'request' ? { ...args[0] } : null;
  const opening = method === 'open' || request?.op === 'open';
  if (opening) {
    const config = { ...(method === 'open' ? args[2] : request.config) };
    if (config.local_owner !== undefined) {
      const owner = raw(config.local_owner);
      if (owner === undefined) return closed();
      config.local_owner = Number(owner);
    }
    if (method === 'open') args = [args[0], args[1], config];
    else request.config = config;
  }
  const handleIndex = { call: 0, accountRequest: 0, ownerRpc: 0, close: 0 }[method];
  if (handleIndex !== undefined || (request && 'handle' in request)) {
    const handle = raw(handleIndex !== undefined ? args[handleIndex] : request.handle);
    if (handle === undefined) return closed();
    if (handleIndex !== undefined) args = [handle, ...args.slice(1)];
    else request.handle = handle;
  }
  if (request) args = [request];
  const reply = await client[method](...args);
  if (opening && reply?.status === 0 && reply.handle) {
    owners.set(reply.handle, from);
    return { ...reply, handle: `${term}.${reply.handle}` };
  }
  if ((method === 'close' || request?.op === 'close') && (reply?.status === 0 || reply?.status === 2)) {
    owners.delete(handleIndex !== undefined ? args[0] : request.handle);
  }
  return reply;
}

// ---- Follower ------------------------------------------------------------------------

async function forward(method, args) {
  for (;;) {
    if (role === 'leader') return serve(method, args, tab);
    if (role === 'stopped') throw new Error('coppice_not_started');
    if (!leader || role === 'electing') {
      channel.postMessage({ t: 'hello', from: tab });
      const timeout = new Promise((resolve) => setTimeout(resolve, 15_000, 'timeout'));
      if ((await Promise.race([leaderReady, timeout])) === 'timeout') throw new Error('coppice_no_leader');
      continue;
    }
    const target = leader.id;
    const id = `${tab}:${nextRequest++}`;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject, leader: target });
      channel.postMessage({ t: 'req', from: tab, to: target, id, method, args });
    });
  }
}

async function onChannel({ data }) {
  if (!data || typeof data !== 'object') return;
  if (data.t === 'leader' && typeof data.id === 'string' && typeof data.term === 'string') {
    if (data.id !== tab) adopt({ id: data.id, term: data.term });
  } else if (data.t === 'hello' && role === 'leader') {
    channel.postMessage({ t: 'leader', id: tab, term });
  } else if (data.t === 'req' && data.to === tab) {
    let reply;
    try {
      reply = { t: 'rep', to: data.from, id: data.id, value: await serve(data.method, data.args ?? [], data.from) };
    } catch (error) {
      reply = { t: 'rep', to: data.from, id: data.id, error: codeOf(error) };
    }
    channel.postMessage(reply);
  } else if (data.t === 'rep' && data.to === tab) {
    const entry = pending.get(data.id);
    if (!entry) return;
    pending.delete(data.id);
    if (data.error) entry.reject(new Error(data.error));
    else entry.resolve(data.value);
  }
}

// ---- Lifecycle -----------------------------------------------------------------------

async function start(settings) {
  if (role !== 'stopped') throw new Error('coppice_started');
  if (!navigator.locks || typeof BroadcastChannel !== 'function') throw new Error('coppice_storage_unavailable');
  options = settings;
  const directory = options.directory ?? 'coppice';
  role = 'starting';
  resetLeaderWait();
  channel = new BroadcastChannel(`coppice:${directory}`);
  channel.onmessage = onChannel;
  let release;
  stopping = new Promise((resolve) => {
    release = resolve;
  });
  stopping.release = release;
  // Held for this worker's lifetime, so the leader can tell when this tab is gone.
  navigator.locks.request(`coppice:tab:${directory}:${tab}`, () => stopping);
  const elected = await new Promise((resolve, reject) => {
    let decided = false;
    navigator.locks.request(`coppice:storage:${directory}`, { ifAvailable: true }, async (lock) => {
      if (!lock) {
        decided = true;
        resolve(false);
        return undefined;
      }
      try {
        await lead();
      } catch (error) {
        role = 'stopped';
        channel?.close();
        channel = null;
        stopping.release();
        reject(error);
        return undefined;
      }
      decided = true;
      resolve(true);
      return stopping;
    }).catch((error) => {
      if (!decided) reject(error);
    });
  });
  if (!elected) {
    role = 'follower';
    // Queue for the storage; this runs when the current leader's worker goes away.
    takeover = new AbortController();
    navigator.locks.request(`coppice:storage:${directory}`, { signal: takeover.signal }, async () => {
      if (role !== 'follower') return undefined;
      try {
        await lead();
      } catch {
        role = 'stopped';
        failPending(null);
        return undefined;
      }
      return stopping;
    }).catch(() => undefined);
    channel.postMessage({ t: 'hello', from: tab });
  }
  return { role: elected ? 'leader' : 'follower' };
}

async function stop() {
  if (role === 'stopped') return true;
  const wasLeader = role === 'leader';
  role = 'stopped';
  takeover?.abort();
  takeover = null;
  failPending(null);
  if (wasLeader) await client?.stop();
  client = null;
  exchange = null;
  term = null;
  channel?.close();
  channel = null;
  stopping?.release();
  return true;
}

self.onmessage = async ({ data }) => {
  const { id, method, args = [] } = data ?? {};
  let reply;
  try {
    let value;
    if (method === 'start') value = await start(args[0] ?? {});
    else if (method === 'stop') value = await stop();
    else if (method === 'role') value = { role, leader: leader?.id === tab ? 'self' : leader ? 'other' : null };
    else if (SDK_METHODS.has(method) || ['approve', 'approvals', 'handles', 'hostExchange'].includes(method)) value = await forward(method, args);
    else throw new Error('coppice_malformed');
    reply = { id, value };
  } catch (error) {
    // Report only a sanitized code; never echo request contents.
    reply = { id, error: codeOf(error) };
  }
  self.postMessage(reply);
};
