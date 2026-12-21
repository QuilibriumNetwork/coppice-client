// Synchronous private files for the Coppice browser client, and the data-key keyring.
//
// Browsers give synchronous, durable file access only through FileSystemSyncAccessHandle,
// and only in a dedicated worker. Creating a handle is asynchronous, so the pool opens a set
// of handles up front and assigns names to them (the approach of SQLite's opfs-sahpool VFS).
// Each pool file starts with a 4096-byte header holding its assigned name; data follows.
// An OPFS sync access handle is exclusive: while one worker holds the pool, no other tab or
// worker can open it, so the pool is also the cross-context single-writer lock.

const HEADER = 4096;
const MAGIC = [0x43, 0x50, 0x4f, 0x4f, 0x4c, 0x00, 0x01, 0x00]; // "CPOOL\0\1\0"
const MAX_NAME = 1024;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

function fnv1a(bytes) {
  let hash = 0x811c9dc5;
  for (const byte of bytes) {
    hash ^= byte;
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash;
}

function validName(name) {
  return typeof name === 'string' && name.startsWith('/') && !name.split('/').some((p) => p === '.' || p === '..') &&
    encoder.encode(name).length <= MAX_NAME && !name.includes('\0');
}

function encodeHeader(name) {
  const header = new Uint8Array(HEADER);
  if (name === null) return header;
  const bytes = encoder.encode(name);
  header.set(MAGIC, 0);
  const view = new DataView(header.buffer);
  view.setUint32(8, 1, true);
  view.setUint16(12, bytes.length, true);
  header.set(bytes, 14);
  view.setUint32(HEADER - 4, fnv1a(header.subarray(0, 14 + bytes.length)), true);
  return header;
}

function decodeHeader(header) {
  if (header.length !== HEADER || MAGIC.some((b, i) => header[i] !== b)) return null;
  const view = new DataView(header.buffer, header.byteOffset, HEADER);
  const length = view.getUint16(12, true);
  if (view.getUint32(8, true) !== 1 || length === 0 || length > MAX_NAME) return null;
  if (view.getUint32(HEADER - 4, true) !== fnv1a(header.subarray(0, 14 + length))) return null;
  try {
    const name = decoder.decode(header.subarray(14, 14 + length));
    return validName(name) ? name : null;
  } catch {
    return null;
  }
}

/** A fixed set of synchronous handles with assigned names. All methods except
 * `open` and `reserve` are synchronous and safe to call from WebAssembly imports. */
export class SyncFilePool {
  #backend;
  #slots = []; // { handle, file, name|null }
  #names = new Map(); // name -> slot index
  #open = new Map(); // id -> slot index
  #busy = new Set(); // slot indexes currently open
  #leases = new Map(); // token -> name
  #leased = new Set();
  #next = 1;
  #closed = false;

  constructor(backend) {
    this.#backend = backend;
  }

  /** Open every existing pool file and add files until at least `free` are unassigned. */
  static async open(backend, { free = 32 } = {}) {
    const pool = new SyncFilePool(backend);
    try {
      for (const file of await backend.list()) {
        const handle = await backend.open(file);
        pool.#adopt(file, handle);
      }
      await pool.reserve(free);
      return pool;
    } catch (error) {
      pool.close();
      throw error;
    }
  }

  #adopt(file, handle) {
    const header = new Uint8Array(HEADER);
    const size = handle.getSize();
    const read = size >= HEADER ? handle.read(header, { at: 0 }) : 0;
    const name = read === HEADER ? decodeHeader(header) : null;
    const index = this.#slots.length;
    this.#slots.push({ handle, file, name: name !== null && !this.#names.has(name) ? name : null });
    if (this.#slots[index].name !== null) this.#names.set(name, index);
  }

  get free() {
    return this.#slots.length - this.#names.size;
  }

  /** Ensure at least `free` unassigned files exist. Call between operations. */
  async reserve(free) {
    if (this.#closed) throw new Error('coppice_storage_closed');
    while (this.free < free) {
      const file = `pool-${String(this.#slots.length).padStart(4, '0')}-${crypto.getRandomValues(new Uint32Array(1))[0].toString(16)}`;
      const handle = await this.#backend.create(file);
      handle.truncate(0);
      handle.write(encodeHeader(null), { at: 0 });
      handle.flush();
      this.#slots.push({ handle, file, name: null });
    }
  }

  #slot(id) {
    const index = this.#open.get(id);
    if (index === undefined || this.#closed) throw new Error('coppice_storage_handle');
    return this.#slots[index];
  }

  #writeHeader(slot, name) {
    const header = encodeHeader(name);
    if (slot.handle.write(header, { at: 0 }) !== HEADER) throw new Error('coppice_storage_write');
    slot.handle.truncate(HEADER);
    slot.handle.flush();
  }

  /** A positive id, 0 when absent, -2 when already open, -1 on error. Flags: 1 create,
   * 2 exclusive create, 4 read-only. */
  openFile(name, flags) {
    if (this.#closed || !validName(name)) return -1;
    let index = this.#names.get(name);
    if (index !== undefined) {
      if (flags & 2) return -1;
      if (this.#busy.has(index)) return -2;
    } else {
      if (!(flags & 1)) return 0;
      index = this.#slots.findIndex((slot) => slot.name === null);
      if (index < 0) return -1;
      try {
        this.#writeHeader(this.#slots[index], name);
      } catch {
        return -1;
      }
      this.#slots[index].name = name;
      this.#names.set(name, index);
    }
    const id = this.#next++;
    this.#open.set(id, index);
    this.#busy.add(index);
    return id;
  }

  closeFile(id) {
    const index = this.#open.get(id);
    if (index === undefined) return -1;
    this.#open.delete(id);
    this.#busy.delete(index);
    return 0;
  }

  read(id, view, offset) {
    return this.#slot(id).handle.read(view, { at: HEADER + offset });
  }

  write(id, view, offset) {
    return this.#slot(id).handle.write(view, { at: HEADER + offset }) === view.length;
  }

  truncate(id, size) {
    this.#slot(id).handle.truncate(HEADER + size);
  }

  sync(id) {
    this.#slot(id).handle.flush();
  }

  size(id) {
    return this.#slot(id).handle.getSize() - HEADER;
  }

  /** 0 when deleted or absent, -1 on error or while open. */
  deleteFile(name) {
    if (this.#closed || !validName(name)) return -1;
    const index = this.#names.get(name);
    if (index === undefined) return 0;
    if (this.#busy.has(index)) return -1;
    try {
      this.#writeHeader(this.#slots[index], null);
    } catch {
      return -1;
    }
    this.#slots[index].name = null;
    this.#names.delete(name);
    return 0;
  }

  /** `{ kind: 0 }` when absent, `{ kind: 1, size }` for a file. */
  stat(name) {
    if (this.#closed || !validName(name)) return { kind: -1, size: 0 };
    const index = this.#names.get(name);
    if (index === undefined) return { kind: 0, size: 0 };
    return { kind: 1, size: this.#slots[index].handle.getSize() - HEADER };
  }

  /** The assigned names, for diagnostics and tests. */
  names() {
    return [...this.#names.keys()].sort();
  }

  /** A positive token for an exclusive lease, or 0 when the name is already leased. */
  acquire(name) {
    if (this.#closed || !validName(name)) return -1;
    if (this.#leased.has(name)) return 0;
    const token = this.#next++;
    this.#leases.set(token, name);
    this.#leased.add(name);
    return token;
  }

  release(token) {
    const name = this.#leases.get(token);
    if (name === undefined) return;
    this.#leases.delete(token);
    this.#leased.delete(name);
  }

  /** Read a whole small file outside SQLite, or null when absent. */
  readWhole(name, limit = 64 * 1024) {
    const id = this.openFile(name, 4);
    if (id === 0) return null;
    if (id < 0) throw new Error('coppice_storage_open');
    try {
      const size = this.size(id);
      if (size > limit) throw new Error('coppice_storage_limit');
      const bytes = new Uint8Array(size);
      if (this.read(id, bytes, 0) !== size) throw new Error('coppice_storage_read');
      return bytes;
    } finally {
      this.closeFile(id);
    }
  }

  /** Replace a whole small file outside SQLite and flush it. */
  writeWhole(name, bytes) {
    const id = this.openFile(name, 1);
    if (id <= 0) throw new Error('coppice_storage_open');
    try {
      this.truncate(id, 0);
      if (!this.write(id, bytes, 0)) throw new Error('coppice_storage_write');
      this.sync(id);
    } finally {
      this.closeFile(id);
    }
  }

  /** Release every handle. The pool cannot be used again. */
  close() {
    if (this.#closed) return;
    this.#closed = true;
    for (const slot of this.#slots) {
      try {
        slot.handle.close();
      } catch {
        // Closing is best effort; the browser releases handles with the worker.
      }
    }
    this.#backend.release?.();
  }
}

/** Origin-private file system storage for a dedicated browser worker. */
export async function opfsBackend(directory = 'coppice') {
  if (typeof FileSystemFileHandle === 'undefined' || !('createSyncAccessHandle' in FileSystemFileHandle.prototype)) {
    throw new Error('coppice_storage_unavailable');
  }
  const root = await navigator.storage.getDirectory();
  const folder = await root.getDirectoryHandle(directory, { create: true });
  const open = async (name, create) => {
    const file = await folder.getFileHandle(name, { create });
    try {
      return await file.createSyncAccessHandle();
    } catch (error) {
      // Another tab or worker holds the pool.
      throw new Error(error?.name === 'NoModificationAllowedError' ? 'coppice_storage_busy' : 'coppice_storage_unavailable', { cause: error });
    }
  };
  return {
    async list() {
      const names = [];
      for await (const [name, entry] of folder.entries()) {
        if (entry.kind === 'file' && name.startsWith('pool-')) names.push(name);
      }
      return names.sort();
    },
    open: (name) => open(name, false),
    create: (name) => open(name, true),
  };
}

// The data key: 32 random bytes, sealed with AES-256-GCM under a non-extractable master key.
const KEY_FORMAT = 1;
const KEY_CONTEXT = encoder.encode('coppice browser data key/1');

/** Master keys in IndexedDB. The CryptoKey is non-extractable: page script can use it to
 * unwrap the data key but cannot export it. It is not hardware- or OS-protected. */
export function indexedDbMasterKeys(name = 'coppice-keyring') {
  const database = () => new Promise((resolve, reject) => {
    const request = indexedDB.open(name, 1);
    request.onupgradeneeded = () => request.result.createObjectStore('keys');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  // Resolve with the request's result once its transaction has durably completed.
  const transact = async (mode, work) => {
    const db = await database();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('keys', mode, { durability: 'strict' });
        const request = work(tx.objectStore('keys'));
        tx.oncomplete = () => resolve(request.result);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  };
  const load = () => transact('readonly', (store) => store.get('master')).then((key) => key ?? null);
  return {
    load,
    async create() {
      const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
      // `add` never replaces a master key another context created first.
      await transact('readwrite', (store) => store.add(key, 'master')).catch(() => undefined);
      const stored = await load();
      if (!stored) throw new Error('coppice_key_unavailable');
      return stored;
    },
  };
}

/** Unwrap the data key, creating one only when no protected file exists yet. A missing or
 * unusable master key or data key with existing files fails closed. The caller must erase
 * the returned bytes after passing them to the module. */
export async function unlockDataKey(pool, masterKeys, { directory = '/coppice' } = {}) {
  const path = `${directory}/data-key`;
  const wrapped = pool.readWhole(path, 1024);
  const others = pool.names().filter((name) => name !== path);
  if (wrapped !== null) {
    const master = await masterKeys.load();
    if (!master) throw new Error('coppice_key_missing');
    try {
      if (wrapped.length !== 1 + 12 + 48 || wrapped[0] !== KEY_FORMAT) throw new Error('format');
      const key = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: wrapped.subarray(1, 13), additionalData: KEY_CONTEXT, tagLength: 128 },
        master, wrapped.subarray(13)));
      if (key.length !== 32) throw new Error('format');
      return key;
    } catch (cause) {
      // An unreadable wrapping with nothing protected under it can be replaced.
      if (others.length) throw new Error('coppice_key_missing', { cause });
    }
  } else if (others.length) {
    throw new Error('coppice_key_missing');
  }
  const master = (await masterKeys.load()) ?? (await masterKeys.create());
  const key = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: KEY_CONTEXT, tagLength: 128 }, master, key));
  const record = new Uint8Array(1 + 12 + sealed.length);
  record[0] = KEY_FORMAT;
  record.set(iv, 1);
  record.set(sealed, 13);
  pool.writeWhole(path, record);
  return key;
}

// Owner approvals the page granted, and denied proposals awaiting its review, sealed with
// AES-256-GCM under the same non-extractable master key, so a tab that takes over as leader
// continues where the previous leader stopped. Nothing is kept in the clear.
const APPROVALS_FORMAT = 1;
const APPROVALS_CONTEXT = encoder.encode('coppice browser approvals/1');
const APPROVALS_LIMIT = 256;

export function indexedDbApprovals(masterKeys, name = 'coppice-approvals') {
  const database = () => new Promise((resolve, reject) => {
    const request = indexedDB.open(name, 1);
    request.onupgradeneeded = () => request.result.createObjectStore('state');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  const transact = async (mode, work) => {
    const db = await database();
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction('state', mode, { durability: 'strict' });
        const request = work(tx.objectStore('state'));
        tx.oncomplete = () => resolve(request.result);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  };
  const empty = () => ({ approved: [], awaiting: [] });
  return {
    /** The saved state; an unreadable record (another master key, damage) reads as empty. */
    async load() {
      const record = await transact('readonly', (store) => store.get('sealed'));
      const master = await masterKeys.load();
      if (!(record instanceof Uint8Array) || !master) return empty();
      try {
        if (record.length < 1 + 12 + 16 || record[0] !== APPROVALS_FORMAT) return empty();
        const clear = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: record.subarray(1, 13), additionalData: APPROVALS_CONTEXT, tagLength: 128 },
          master, record.subarray(13));
        const value = JSON.parse(new TextDecoder().decode(clear));
        const strings = (list) => (Array.isArray(list) ? list : []);
        return {
          approved: strings(value.approved).filter((key) => typeof key === 'string').slice(-APPROVALS_LIMIT),
          awaiting: strings(value.awaiting).filter((p) => p && typeof p === 'object').slice(-32),
        };
      } catch {
        return empty();
      }
    },
    /** Replace the saved state with `approved` (intent keys) and `awaiting` (proposals). */
    async save({ approved, awaiting }) {
      const master = await masterKeys.load();
      if (!master) throw new Error('coppice_key_missing');
      const clear = encoder.encode(JSON.stringify({
        approved: [...approved].slice(-APPROVALS_LIMIT),
        awaiting: [...awaiting].slice(-32),
      }));
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const sealed = new Uint8Array(await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: APPROVALS_CONTEXT, tagLength: 128 }, master, clear));
      const record = new Uint8Array(1 + 12 + sealed.length);
      record[0] = APPROVALS_FORMAT;
      record.set(iv, 1);
      record.set(sealed, 13);
      await transact('readwrite', (store) => store.put(record, 'sealed'));
    },
  };
}
