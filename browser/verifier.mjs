const MAX_STATEMENT = 256 * 1024;
const encoder = new TextEncoder();

function readHex(value, minimum, maximum = minimum) {
  if (value instanceof Uint8Array && value.length >= minimum && value.length <= maximum) return value;
  if (typeof value !== 'string' || value.length > maximum * 2 + 2) {
    throw new TypeError('Invalid public verification pin');
  }
  const text = value.startsWith('0x') ? value.slice(2) : value;
  if (text.length < minimum * 2 || text.length > maximum * 2 || text.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(text)) {
    throw new TypeError('Invalid public verification pin');
  }
  return Uint8Array.from(text.match(/../g), pair => Number.parseInt(pair, 16));
}

const hex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

/** Instantiate a trusted, locally supplied Coppice public verifier module. */
export async function createAccountVerifier(source) {
  const module = source instanceof WebAssembly.Module ? source : await WebAssembly.compile(source);
  // Zig's reactor may link these diagnostic stdio calls. The worker has no descriptors.
  const badDescriptor = () => 8;
  const wasi = {
    fd_close: badDescriptor,
    fd_seek: badDescriptor,
    fd_write: badDescriptor,
    proc_exit() { throw new Error('Coppice verifier stopped'); },
  };
  for (const { module: namespace, name, kind } of WebAssembly.Module.imports(module)) {
    if (namespace !== 'wasi_snapshot_preview1' || kind !== 'function' || !Object.hasOwn(wasi, name)) {
      throw new TypeError('Unexpected Coppice verifier import');
    }
  }
  const { exports } = new WebAssembly.Instance(module, { wasi_snapshot_preview1: wasi });
  exports._initialize();
  let active = true;

  function verifyCertificate(fields, verify, invalidMessage) {
    const buffer = new Uint8Array(exports.memory.buffer, exports.coppice_verifier_buffer());
    let offset = 0;
    for (const field of fields) {
      buffer.set(field, offset);
      offset += field.length;
    }
    let status;
    try {
      status = verify();
    } catch (cause) {
      active = false;
      throw new Error('Coppice verifier stopped', { cause });
    }
    if (status !== 0) throw new Error(invalidMessage);
    return true;
  }

  return Object.freeze({
    /** Verify a child group against a parent authority pinned independently by the caller. */
    verifyChildGroup({ parent, parentAuthority, child, childAuthority, context, signature }) {
      if (!active) throw new Error('Reopen the Coppice verifier');
      if (typeof exports.coppice_verify_child_group !== 'function') throw new Error('Load a verifier with child group support');
      const parentKey = readHex(parentAuthority, 897, MAX_STATEMENT);
      const childKey = readHex(childAuthority, 897, MAX_STATEMENT);
      const fields = [readHex(parent, 32), readHex(child, 32), readHex(context, 32),
        readHex(signature, 666), parentKey, childKey];
      return verifyCertificate(fields, () => exports.coppice_verify_child_group(parentKey.length, childKey.length),
        'Invalid Coppice child group certificate');
    },
    /** Verify an application digest against an independently pinned group owner and scope. */
    verifyGroupDocument({ group, owner, scope, revision, digest, signature }) {
      if (!active) throw new Error('Reopen the Coppice verifier');
      if (typeof exports.coppice_verify_group_document !== 'function') throw new Error('Load a verifier with group document support');
      if (typeof revision !== 'bigint' && !Number.isSafeInteger(revision)) throw new TypeError('Invalid document revision');
      const sequence = BigInt(revision);
      if (sequence < 1n || sequence > 0xffff_ffff_ffff_ffffn) throw new RangeError('Invalid document revision');
      const ownerKey = readHex(owner, 897, MAX_STATEMENT);
      const fields = [readHex(group, 32), readHex(scope, 32), readHex(digest, 32), readHex(signature, 666), ownerKey];
      return verifyCertificate(fields, () => exports.coppice_verify_group_document(ownerKey.length, sequence),
        'Invalid Coppice group document signature');
    },
    /** Verify exact UTF-8 statement bytes against independent pins. Supply the last
     * witnessed statement to require a direct successor. Revisions are BigInts. */
    verifyStatement({ application, deployment, publicKey, statement, previous = null }) {
      if (!active) throw new Error('Reopen the Coppice verifier');
      if (typeof application !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(application)) {
        throw new TypeError('Invalid application domain');
      }
      if (!(statement instanceof Uint8Array) || !statement.length || statement.length > MAX_STATEMENT ||
          (previous !== null && (!(previous instanceof Uint8Array) || !previous.length || previous.length > MAX_STATEMENT))) {
        throw new RangeError('Invalid account statement length');
      }
      const app = encoder.encode(application);
      const scope = readHex(deployment, 32);
      const root = readHex(publicKey, 897);
      const pointer = exports.coppice_verifier_buffer();
      const input = new Uint8Array(exports.memory.buffer, pointer);
      input.set(app);
      input.set(scope, app.length);
      input.set(root, app.length + 32);
      const offset = app.length + 32 + 897;
      input.set(statement, offset);
      if (previous !== null) input.set(previous, offset + statement.length);
      let status;
      try {
        status = exports.coppice_verify_statement(app.length, statement.length, previous?.length ?? 0);
      } catch (cause) {
        active = false;
        throw new Error('Coppice verifier stopped', { cause });
      }
      if (status !== 0) {
        throw new Error('Invalid Coppice account statement');
      }
      const output = new Uint8Array(exports.memory.buffer, pointer, 72);
      return Object.freeze({
        account: hex(output.subarray(0, 32)),
        digest: hex(output.subarray(32, 64)),
        revision: new DataView(output.buffer, output.byteOffset, 72).getBigUint64(64, true),
      });
    },
  });
}
