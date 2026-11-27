// A browser client process that the kill test terminates during an upload.
import { readFileSync } from 'node:fs';
import { openCoppiceClient } from '../coppice-client.mjs';
import { SyncFilePool } from '../storage.mjs';
import { nodeBackend, testMasterKeys } from '../node.mjs';
import { relayRoutes } from '../transport.mjs';
import { atomicsTransport } from '../atomics.mjs';

const [wasm, pool, masterKey, origin, server, ownerRoute, ownerContact, slot, draft] = process.argv.slice(2);
const routes = relayRoutes({ servers: { [server]: origin }, owners: { [ownerRoute]: server }, allowLoopbackHttp: true });
const client = await openCoppiceClient({
  module: readFileSync(wasm),
  pool: await SyncFilePool.open(await nodeBackend(pool)),
  masterKeys: testMasterKeys(masterKey),
  transport: await atomicsTransport(routes, { timeout: 120_000 }),
});
const opened = await client.open('endpoint', slot, { version: 1, mode: { kind: 'existing' }, server, owner_contact: ownerContact });
if (opened.status !== 0) process.exit(3);
// The peer holds this upload's reply; the parent kills this process while it waits.
await client.call(opened.handle, { op: 'send', sequence: 1, bytes: draft });
process.exit(4);
