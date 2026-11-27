// Shared fixtures for the browser client tests: the native peer process, per-profile
// storage, and direct edits of pool files for tampering and rollback checks.
import { spawn } from 'node:child_process';
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { DatabaseSync } from 'node:sqlite';
import { openCoppiceClient, ok } from '../coppice-client.mjs';
import { SyncFilePool } from '../storage.mjs';
import { nodeBackend, testMasterKeys } from '../node.mjs';
import { relayRoutes } from '../transport.mjs';
import { atomicsTransport } from '../atomics.mjs';

export { ok };
export const crate = new URL('../', import.meta.url).pathname;
export const hex = (value) => Buffer.from(value).toString('hex');
export const text = (value) => Buffer.from(value, 'hex').toString('utf8');
export const vector = JSON.parse(readFileSync(new URL('../../../tests/fixtures/identity-v1.json', import.meta.url)));

export function scratch(label) {
  return mkdtempSync(path.join(tmpdir(), `coppice-browser-${label}-`));
}

/** Start the native peer. `args` select a remote delivery service. */
export async function startPeer(args = []) {
  const directory = scratch('peer');
  const child = spawn('cargo', ['run', '--offline', '--locked', '--quiet', '-p', 'coppice-browser-client',
    '--example', 'native_peer', '--', '--directory', directory, ...args],
  { cwd: crate, stdio: ['ignore', 'pipe', 'inherit'] });
  const line = await new Promise((resolve, reject) => {
    child.once('exit', (code) => reject(new Error(`native peer exited with ${code}`)));
    readline.createInterface({ input: child.stdout }).once('line', resolve);
  });
  const { port, server, label } = JSON.parse(line);
  const origin = `http://127.0.0.1:${port}`;
  const control = async (op, body = {}) => {
    const response = await fetch(`${origin}/test/${op}`, { method: 'POST', body: JSON.stringify(body) });
    if (!response.ok) throw new Error(`peer ${op} failed`);
    return response.json();
  };
  const setup = await control('setup');
  return {
    origin, server, label, setup, control,
    request: (request) => control('request', request),
    stop() {
      child.kill();
      rmSync(directory, { recursive: true, force: true });
    },
  };
}

/** Routes for delivery (the peer, or another service) and governance (the peer's owner). */
export function peerRoutes(peer, delivery = peer.origin) {
  return relayRoutes({
    servers: { [peer.server]: delivery, [peer.label]: peer.origin },
    owners: { [peer.setup.owner_route]: peer.label },
    allowLoopbackHttp: true,
  });
}

/** One browser profile: a pool directory and its master key. */
export function profile(module, label) {
  const dir = scratch(label);
  const pool = path.join(dir, 'pool');
  const masterKey = path.join(dir, 'master.key');
  return {
    dir, pool, masterKey,
    async start({ routes = null, authorize, transport } = {}) {
      const exchange = transport ?? (routes ? await atomicsTransport(routes) : () => {
        throw new Error('offline');
      });
      const files = await SyncFilePool.open(await nodeBackend(pool));
      try {
        const client = await openCoppiceClient({
          module, pool: files, masterKeys: testMasterKeys(masterKey), transport: exchange, authorize,
        });
        return {
          ...client,
          async stop() {
            await client.stop();
            exchange.close?.();
          },
        };
      } catch (error) {
        files.close();
        exchange.close?.();
        throw error;
      }
    },
  };
}

/** Map each assigned pool name to its file. */
export function poolFiles(pool) {
  const files = new Map();
  for (const name of readdirSync(pool)) {
    const header = readFileSync(path.join(pool, name)).subarray(0, 4096);
    const length = header.readUInt16LE(12);
    if (header.readUInt32LE(8) === 1 && length) files.set(header.subarray(14, 14 + length).toString('utf8'), path.join(pool, name));
  }
  return files;
}

const backups = scratch('backups');
process.once('exit', () => rmSync(backups, { recursive: true, force: true }));
/** Copy a file outside its pool directory, which adopts every file it contains. */
export function backup(file) {
  const copy = path.join(backups, `${path.basename(file)}-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  copyFileSync(file, copy);
  return copy;
}

/** Edit the SQLite database stored in one pool file. */
export function editDatabase(file, edit) {
  const bytes = readFileSync(file);
  const work = mkdtempSync(path.join(tmpdir(), 'coppice-edit-'));
  const database = path.join(work, 'edit.sqlite');
  writeFileSync(database, bytes.subarray(4096));
  const db = new DatabaseSync(database);
  try {
    edit(db);
  } finally {
    db.close();
  }
  writeFileSync(file, Buffer.concat([bytes.subarray(0, 4096), readFileSync(database)]));
  rmSync(work, { recursive: true, force: true });
}

export function makeDirectory(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/** Run plan/provision/accept/poll for the given endpoints, the native test's `provision`. */
export async function provision(sides, members, tickets = 4) {
  const plan = ok(await sides[0].call({ op: 'plan_inventory', members }));
  for (const publisher of plan.publishers) {
    const index = members.indexOf(publisher);
    const offers = [];
    for (const side of sides) offers.push(ok(await side.call({ op: 'join_request' })).offer);
    const result = ok(await sides[index].call({
      op: 'provision_inventory', plan: plan.plan, offers, producer: members[0], tickets,
    }));
    for (const delivery of result.deliveries) {
      const recipient = sides[members.indexOf(delivery.recipient)];
      const accepted = ok(await recipient.call({ op: 'accept_enrollment', bytes: delivery.private_item }));
      if (!accepted.accepted) throw new Error('enrollment not accepted');
    }
    for (const side of sides) ok(await side.call({ op: 'poll' }));
  }
}
