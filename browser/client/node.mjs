// Node implementations of the browser client's storage boundary, for tests and tools.
// The pool format and every SDK code path are the same as in a browser worker; only the
// synchronous file handles differ. Node has no non-extractable key storage: the master keys
// here are for tests and must never protect real accounts.
import fs from 'node:fs';
import path from 'node:path';

const held = new Set();

function handle(fd) {
  return {
    read(view, { at }) {
      let total = 0;
      while (total < view.length) {
        const n = fs.readSync(fd, view, total, view.length - total, at + total);
        if (n === 0) break;
        total += n;
      }
      return total;
    },
    write(view, { at }) {
      let total = 0;
      while (total < view.length) total += fs.writeSync(fd, view, total, view.length - total, at + total);
      return total;
    },
    truncate: (size) => fs.ftruncateSync(fd, size),
    getSize: () => fs.fstatSync(fd).size,
    flush: () => fs.fsyncSync(fd),
    close: () => fs.closeSync(fd),
  };
}

/** Pool files in a private directory. Like OPFS sync access handles, a directory is held
 * exclusively, here by one pool per process at a time. */
export async function nodeBackend(directory) {
  const root = path.resolve(directory);
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  if (held.has(root)) throw new Error('coppice_storage_busy');
  held.add(root);
  const open = (name, flags) => handle(fs.openSync(path.join(root, name), flags, 0o600));
  return {
    async list() {
      return fs.readdirSync(root).filter((name) => name.startsWith('pool-')).sort();
    },
    open: async (name) => open(name, 'r+'),
    create: async (name) => {
      const created = open(name, 'wx+');
      const dir = fs.openSync(root, 'r');
      try {
        fs.fsyncSync(dir);
      } finally {
        fs.closeSync(dir);
      }
      return created;
    },
    release: () => held.delete(root),
  };
}

/** Test-only master keys that persist across processes as a raw key file. */
export function testMasterKeys(file) {
  const load = async () => {
    let raw;
    try {
      raw = fs.readFileSync(file);
    } catch (error) {
      if (error.code === 'ENOENT') return null;
      throw error;
    }
    return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  };
  return {
    load,
    async create() {
      fs.writeFileSync(file, crypto.getRandomValues(new Uint8Array(32)), { flag: 'wx', mode: 0o600 });
      return load();
    },
  };
}
