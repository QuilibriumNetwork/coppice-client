// A private instance of the Quorum delivery service for tests that restart it: the binary
// the development stack builds, with its own state directory and loopback ports.
import { spawn } from 'node:child_process';
import { chmodSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { scratch } from './helpers.mjs';

export const RELAY_BINARY = new URL('../../../../quorum-api/coppice/target/debug/quorum-coppice-backend', import.meta.url).pathname;

const freePort = () => new Promise((resolve) => {
  const server = net.createServer().listen(0, '127.0.0.1', () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});

export async function startRelay({ binary = RELAY_BINARY, origins = [] } = {}) {
  const dir = scratch('relay');
  chmodSync(dir, 0o700);
  mkdirSync(path.join(dir, 'data'), { mode: 0o700 });
  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('');
  const cutover = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) => b.toString(16).padStart(2, '0')).join('');
  writeFileSync(path.join(dir, 'admin.secret'), token, { mode: 0o600 });
  const [http, admin, relay] = [await freePort(), await freePort(), await freePort()];
  writeFileSync(path.join(dir, 'config.json'), JSON.stringify({
    protocol: 2, cutover_id: cutover, data_dir: 'data', http_listen: `127.0.0.1:${http}`, admin_listen: `127.0.0.1:${admin}`,
    admin_token_file: 'admin.secret', wake_reader_token_file: null, relay_listen: [`/ip4/127.0.0.1/tcp/${relay}`],
    peers: [], group_files: [], owners: {}, allowed_origins: origins, maintenance_seconds: 10, max_inflight: 16,
    limits: { objects: 100000, bytes: 1073741824, objects_per_group: 100000, bytes_per_group: 1073741824,
      variants_per_ciphertext: 16, groups_per_account: 16 },
  }), { mode: 0o600 });
  let child;
  const adminOrigin = `http://127.0.0.1:${admin}`;
  const launch = async () => {
    child = spawn(binary, ['serve', 'config.json'], { cwd: dir, stdio: 'ignore' });
    for (let i = 0; i < 300; i++) {
      try {
        const status = await (await fetch(`${adminOrigin}/admin/status`, { headers: { Authorization: `Bearer ${token}` } })).json();
        if (status.server_identity) return status.server_identity;
      } catch {
        // Not listening yet.
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('the private relay did not start');
  };
  const stop = () => new Promise((resolve) => {
    child.once('exit', resolve);
    child.kill();
  });
  const server = await launch();
  const call = (method, route, body) => fetch(`${adminOrigin}${route}`, {
    method, body, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
  });
  return {
    origin: `http://127.0.0.1:${http}`, server, deployment: cutover,
    /** The account service as the Quorum API would call it, over the relay's admin API. */
    accounts: {
      async publish(account, statement) {
        const response = await call('PUT', `/admin/accounts/${account}`, JSON.stringify(statement));
        if (!response.ok) throw new Error(`statement rejected: ${response.status} ${await response.text()}`);
      },
      async signed(method, target, body, proof) {
        const route = target === '/v2/messaging/owner-host' ? '/admin/owner-host'
          : target.replace('/v2/messaging/groups/', '/admin/admissions/');
        const response = await call('POST', route, JSON.stringify({ proof, method, target, body: Buffer.from(body).toString('hex') }));
        if (!response.ok) throw new Error(`account request rejected: ${response.status} ${await response.text()}`);
        return response.json();
      },
    },
    /** Restart with the same state; in-memory owner leases are lost, as in production. */
    async restart() {
      await stop();
      if ((await launch()) !== server) throw new Error('the relay identity changed');
    },
    async close() {
      await stop();
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
