// The Coppice browser client: the native SDK compiled to WebAssembly, served in-process.
//
// Requests and replies follow `coppice-desktop-host` exactly: capabilities, probe, identity,
// open, call, account_request, owner_rpc and close, each returning `{status, value}`. Run it
// in a dedicated worker (see worker.mjs): every SDK operation blocks its thread on storage
// and network, as native calls block their worker. Never log requests or replies; they carry
// seeds, private setup material and plaintext.
import { unlockDataKey } from './storage.mjs';

const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const HOST_IMPORTS = new Set(['random', 'now', 'file_open', 'file_close', 'file_read', 'file_write',
  'file_truncate', 'file_sync', 'file_size', 'file_delete', 'file_stat', 'lease_acquire',
  'lease_release', 'exchange', 'authorize']);
const WASI_IMPORTS = new Set(['fd_close', 'fd_seek', 'fd_write', 'proc_exit']);
const START_ERRORS = { 1: 'coppice_key_mismatch', 2: 'coppice_storage_unavailable', 3: 'coppice_started', 4: 'coppice_malformed' };

/** Unwrap the data key and start one client over `pool`.
 *
 * - `module`: the trusted local `coppice-client.wasm`, compiled or as bytes.
 * - `pool`: a `SyncFilePool` (OPFS in a worker, or files under Node).
 * - `masterKeys`: `{load, create}` for the non-extractable master key.
 * - `transport(kind, route, body)`: synchronous exchange returning the reply bytes.
 * - `authorize(proposal)`: synchronous owner decision; return `true` only for a complete,
 *   independently consented proposal. Omit it for clients that never open an owner.
 */
export async function openCoppiceClient({ module, pool, masterKeys, transport, authorize = () => false, directory = '/coppice' }) {
  const compiled = module instanceof WebAssembly.Module ? module : await WebAssembly.compile(module);
  for (const { module: namespace, name, kind } of WebAssembly.Module.imports(compiled)) {
    const known = (namespace === 'coppice_host' && HOST_IMPORTS.has(name)) ||
      (namespace === 'wasi_snapshot_preview1' && WASI_IMPORTS.has(name));
    if (!known || kind !== 'function') throw new TypeError('Unexpected Coppice client import');
  }
  if (!/^\/[A-Za-z0-9._-]{1,64}$/.test(directory)) throw new TypeError('Invalid Coppice directory');
  await pool.reserve(16);
  const dataKey = await unlockDataKey(pool, masterKeys, { directory });

  let memory;
  const bytes = (pointer, length) => new Uint8Array(memory.buffer, pointer, length);
  const text = (pointer, length) => decoder.decode(bytes(pointer, length));
  const view = () => new DataView(memory.buffer);
  const guard = (fallback, work) => {
    try {
      return work();
    } catch {
      return fallback;
    }
  };
  const host = {
    random(pointer, length) {
      return guard(-1, () => {
        for (let offset = 0; offset < length; offset += 65536) {
          crypto.getRandomValues(bytes(pointer + offset, Math.min(65536, length - offset)));
        }
        return 0;
      });
    },
    now: (out) => guard(-1, () => {
      view().setFloat64(out, Date.now(), true);
      return 0;
    }),
    file_open: (pointer, length, flags) => guard(-1, () => pool.openFile(text(pointer, length), flags)),
    file_close: (id) => guard(-1, () => pool.closeFile(id)),
    file_read: (id, pointer, length, offset) => guard(-1, () => pool.read(id, bytes(pointer, length), offset)),
    file_write: (id, pointer, length, offset) => guard(-1, () => (pool.write(id, bytes(pointer, length), offset) ? 0 : -1)),
    file_truncate: (id, size) => guard(-1, () => {
      pool.truncate(id, size);
      return 0;
    }),
    file_sync: (id) => guard(-1, () => {
      pool.sync(id);
      return 0;
    }),
    file_size: (id) => guard(-1, () => pool.size(id)),
    file_delete: (pointer, length) => guard(-1, () => pool.deleteFile(text(pointer, length))),
    file_stat: (pointer, length, out) => guard(-1, () => {
      const { kind, size } = pool.stat(text(pointer, length));
      if (kind === 1) view().setFloat64(out, size, true);
      return kind;
    }),
    lease_acquire: (pointer, length) => guard(-1, () => pool.acquire(text(pointer, length))),
    lease_release: (token) => guard(undefined, () => pool.release(token)),
    exchange(kind, route, body, length, out, capacity, written) {
      return guard(-1, () => {
        const reply = transport(kind, bytes(route, 32).slice(), bytes(body, length).slice());
        if (!(reply instanceof Uint8Array) || reply.length === 0 || reply.length > capacity) return -1;
        bytes(out, reply.length).set(reply);
        reply.fill(0);
        view().setUint32(written, reply.length, true);
        return 1;
      });
    },
    authorize: (pointer, length) => guard(-1, () => {
      const decision = authorize(JSON.parse(text(pointer, length)));
      return decision === true ? 1 : decision === false ? 0 : -1;
    }),
  };
  const badDescriptor = () => 8;
  const wasi = {
    fd_close: badDescriptor,
    fd_seek: badDescriptor,
    fd_write: badDescriptor,
    proc_exit() {
      throw new Error('Coppice client stopped');
    },
  };
  let instance;
  try {
    instance = new WebAssembly.Instance(compiled, { coppice_host: host, wasi_snapshot_preview1: wasi });
  } catch (error) {
    dataKey.fill(0);
    throw error;
  }
  const exports = instance.exports;
  memory = exports.memory;
  let failed = false;
  let stopped = false;
  const fail = (cause) => {
    failed = true;
    pool.close();
    return new Error('coppice_worker_failed', { cause });
  };

  // Copy into module memory, run, then erase and release every buffer.
  const withBuffer = (source, work) => {
    const pointer = exports.coppice_alloc(source.length);
    if (!pointer) throw new Error('coppice_limit');
    try {
      bytes(pointer, source.length).set(source);
      return work(pointer);
    } finally {
      exports.coppice_release(pointer, source.length);
    }
  };
  try {
    exports._initialize();
    const path = encoder.encode(directory);
    const status = withBuffer(dataKey, (key) => withBuffer(path, (dir) => exports.coppice_start(key, 32, dir, path.length)));
    if (status !== 0) throw new Error(START_ERRORS[status] ?? 'coppice_storage_unavailable');
  } catch (error) {
    pool.close();
    throw error instanceof WebAssembly.RuntimeError ? new Error('coppice_worker_failed', { cause: error }) : error;
  } finally {
    dataKey.fill(0);
  }

  const send = (request) => {
    if (failed) return { status: 4, value: { error: 'worker_failed' } };
    if (stopped) return { status: 2, value: { error: 'closed' } };
    const input = encoder.encode(JSON.stringify(request));
    try {
      return withBuffer(input, (pointer) => {
        const out = exports.coppice_alloc(8);
        try {
          const status = exports.coppice_request(pointer, input.length, out);
          if (status !== 0) {
            return { status: status === 5 ? 5 : 1, value: { error: status === 5 ? 'reentrant' : 'malformed' } };
          }
          const words = view();
          const replyPointer = words.getUint32(out, true);
          const replyLength = words.getUint32(out + 4, true);
          try {
            return JSON.parse(text(replyPointer, replyLength));
          } finally {
            exports.coppice_release(replyPointer, replyLength);
          }
        } finally {
          exports.coppice_release(out, 8);
        }
      });
    } catch (error) {
      if (error instanceof WebAssembly.RuntimeError) throw fail(error);
      throw error;
    } finally {
      input.fill(0);
    }
  };

  // Calls are serialized; each one runs to completion on this thread.
  let queue = Promise.resolve();
  const serialized = (work) => {
    const result = queue.then(work);
    queue = result.catch(() => undefined);
    return result;
  };
  const roomy = async () => {
    if (!failed && !stopped) await pool.reserve(16);
  };
  const hexBody = (body) => {
    if (!(body instanceof Uint8Array)) throw new TypeError('Body must be a Uint8Array');
    return Array.from(body, (b) => b.toString(16).padStart(2, '0')).join('');
  };

  return Object.freeze({
    /** Send one raw request object and return its `{status, value}` reply. */
    request: (request) => serialized(async () => {
      await roomy();
      return send(request);
    }),
    capabilities: () => serialized(() => send({ op: 'capabilities' })),
    probe: (kind, slot) => serialized(() => send({ op: 'probe', kind, slot })),
    identity: (command) => serialized(() => send({ op: 'identity', command })),
    open: (kind, slot, config) => serialized(async () => {
      await roomy();
      return send({ op: 'open', kind, slot, config });
    }),
    call: (handle, command) => serialized(async () => {
      await roomy();
      return send({ op: 'call', handle, command });
    }),
    accountRequest: (handle, metadata, body = new Uint8Array()) =>
      serialized(() => send({ op: 'account_request', handle, metadata, body: hexBody(body) })),
    ownerRpc: (handle, body) => serialized(() => send({ op: 'owner_rpc', handle, body: hexBody(body) })),
    close: (handle) => serialized(() => send({ op: 'close', handle })),
    /** Close every handle, erase the data key and release storage. */
    stop: () => serialized(() => {
      if (stopped) return;
      stopped = true;
      try {
        if (!failed) exports.coppice_stop();
      } finally {
        pool.close();
      }
    }),
    get failed() {
      return failed;
    },
  });
}

/** Return `value.ok` from a successful reply, or throw `coppice_<code>`. */
export function ok(reply) {
  if (reply?.status !== 0 || !reply.value || !('ok' in reply.value)) {
    throw new Error(`coppice_${reply?.value?.error ?? 'failed'}`);
  }
  return reply.value.ok;
}
