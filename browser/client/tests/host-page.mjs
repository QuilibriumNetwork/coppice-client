// The page for tests/browser-owner-host.mjs. It creates an account and an owner in its
// worker, admits the group through the test's account service, and hosts the owner through
// the relay's kind-2 channel with owner-host.mjs, using the worker's proxy and hostExchange.
import { connectCoppiceWorker } from '../connect.mjs';
import { OwnerHost } from '../owner-host.mjs';

const config = await (await fetch('/config')).json();
const coppice = connectCoppiceWorker(new Worker(new URL('../worker.mjs', import.meta.url), { type: 'module' }));
window.coppice = coppice;
window.step = 'start';
const ok = (reply) => {
  if (reply?.status !== 0) throw new Error(`coppice_${reply?.value?.error ?? 'failed'} at ${window.step}`);
  return reply.value.ok;
};
const encode = (value) => new TextEncoder().encode(JSON.stringify(value));
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const now = () => Math.floor(Date.now() / 1000);
// The application's account service; here a test endpoint on the page's own server.
const service = async (path, body) => {
  const response = await fetch(path, { method: 'POST', body: JSON.stringify(body) });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
};

async function setup() {
  await coppice.start({ wasmUrl: '/build/coppice-client.wasm', routes: config.routes });
  window.step = 'account';
  const seed = hex(crypto.getRandomValues(new Uint8Array(64)));
  const account = await coppice.open('account', 'e1'.repeat(32), {
    version: 1, application: 'quorum.account.v2', deployment: config.deployment, mode: { kind: 'create', seed },
  });
  const { account: accountId, device_id: device } = ok(account);
  window.step = 'enrollment';
  const { statement } = ok(await coppice.call(account.handle, { op: 'enrollment', seed }));
  ok(await coppice.call(account.handle, { op: 'observe', statement }));
  window.step = 'publish';
  await service('/svc/publish', { account: accountId, statement });
  const sign = async (method, target, body) => ok(await coppice.accountRequest(account.handle,
    { statement, method, target, timestamp: now() }, body)).proof;
  const signed = async (method, target, body) => service('/svc/signed', { method, target, body: hex(body), proof: await sign(method, target, body) });

  window.step = 'owner';
  const owner = await coppice.open('owner', 'e2'.repeat(32), { version: 1, mode: { kind: 'create' } });
  const initial = ok(owner);
  const group = ok(await coppice.call(owner.handle, { op: 'group_setup' }));
  window.step = 'admission';
  await signed('PUT', `/v2/messaging/groups/${initial.group}`, encode({ version: 1, server: config.server, delivery: group.delivery }));
  window.step = 'host';
  window.registered = 0;
  const host = new OwnerHost({
    client: coppice,
    exchange: (route, bytes) => coppice.hostExchange(route, bytes),
    server: config.server,
    lease: async () => ({ deployment: config.deployment, account: accountId, device }),
    async register(registration) {
      const reply = await signed('POST', '/v2/messaging/owner-host', encode(registration));
      window.registered++;
      return reply.result;
    },
    sources: async () => [{ group: initial.group, route: initial.route, server: config.server, owner: owner.handle }],
  });
  window.hosting = host.run({ idle: 100 });
  return { owner: owner.handle, initial, bootstrap: group.bootstrap };
}
window.ready = setup();
