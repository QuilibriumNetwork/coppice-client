// Host member-held owners through the delivery relay while a page is open: the browser
// counterpart of the native apps' CoppiceOwnerHost. The relay sees a public lease and a
// bearer token; sealed owner requests and replies stay opaque to it.
//
// One pass renews at most one lease, polls up to 64 leases with one kind-2 frame, answers
// one sealed request through `owner_rpc`, and replays an unacknowledged answer byte for byte
// until the caller's wait expires. A relay that no longer knows a lease (after a restart)
// reports it, and the next pass registers it again. Run one host per origin, for example
// under a Web Lock in the leading tab, and never log frames, tokens or leases.
const MAX_FRAME = 8 * 1024 * 1024;
const IDENTIFIER = /^(?!0{64}$)[0-9a-f]{64}$/;
const nowSeconds = () => Math.floor(Date.now() / 1000);

const fromHex = (value) => Uint8Array.from(value.match(/../g) ?? [], (b) => parseInt(b, 16));
const same = (a, b) => a.length === b.length && a.every((v, i) => v === b[i]);

export class OwnerHost {
  #client;
  #exchange;
  #server;
  #register;
  #lease;
  #sources;
  #credentials = new Map(); // group -> { token, registration, digest, expires, registered }
  #retryAfter = new Map();
  #pollOffset = 0;
  #pending = null;
  #closed = false;

  /**
   * - `client`: `{call(handle, command), ownerRpc(handle, bytes)}`, the client or a page proxy.
   * - `exchange(route, bytes)`: one kind-2 frame to the pinned relay, returning its reply.
   * - `server`: the relay's pinned server identity (hex).
   * - `lease(source, now)`: `{deployment, account, device}` of this installation's current
   *   authorized device, from its witnessed account statement.
   * - `register(registration)`: submit the lease through the account service with a fresh
   *   account request proof; return its receipt `{group, route, server, digest, expires}`.
   * - `sources()`: the owners to host now, `[{group, route, server, owner}]`, where `owner`
   *   is an open owner handle.
   */
  constructor({ client, exchange, server, register, lease, sources }) {
    if (!IDENTIFIER.test(server)) throw new TypeError('coppice_route');
    this.#client = client;
    this.#exchange = exchange;
    this.#server = fromHex(server);
    this.#register = register;
    this.#lease = lease;
    this.#sources = sources;
  }

  async #wire(bytes) {
    if (this.#closed) throw new Error('coppice_closed');
    const reply = await this.#exchange(this.#server, bytes);
    if (!(reply instanceof Uint8Array) || reply.length === 0) throw new Error('coppice_response');
    return reply;
  }

  async #finish(now) {
    const current = this.#pending;
    if (!current) return;
    if (current.until > now) {
      const ack = await this.#wire(current.bytes);
      if (!(ack.length === 1 && (ack[0] === 0 || ack[0] === 3))) throw new Error('coppice_response');
    }
    current.bytes.fill(0);
    this.#pending = null;
  }

  async #renew(source, now) {
    let credential = this.#credentials.get(source.group);
    if (!credential || credential.expires <= now + 15) {
      const scope = await this.#lease(source, now);
      const reply = await this.#client.call(source.owner, {
        op: 'host_lease', deployment: scope.deployment, server: source.server,
        account: scope.account, device: scope.device, now,
      });
      const proof = reply?.status === 0 ? reply.value.ok : null;
      if (!proof || !/^[0-9a-f]{64}$/.test(proof.token) || !/^([0-9a-f]{2}){1,2048}$/.test(proof.lease) ||
          proof.route !== source.route || !IDENTIFIER.test(proof.digest) ||
          !Number.isSafeInteger(proof.expires) || proof.expires - now < 1 || proof.expires - now > 120) {
        throw new Error('coppice_invalid_owner_lease');
      }
      credential?.token.fill(0);
      credential = {
        token: fromHex(proof.token), digest: proof.digest, expires: proof.expires, registered: false,
        registration: { version: 1, group: source.group, route: source.route, digest: proof.digest,
          expires: proof.expires, lease: proof.lease },
      };
      this.#credentials.set(source.group, credential);
    }
    const receipt = await this.#register({ ...credential.registration });
    if (receipt?.group !== source.group || receipt.route !== source.route || receipt.server !== source.server ||
        receipt.digest !== credential.digest || receipt.expires !== credential.expires) {
      throw new Error('coppice_owner_host_receipt');
    }
    credential.registered = true;
  }

  /** One bounded pass. Resolves `true` when more work can run immediately. */
  async pass(now = nowSeconds()) {
    if (this.#closed) throw new Error('coppice_closed');
    if (this.#pending) {
      await this.#finish(now);
      return true;
    }
    const sources = await this.#sources();
    const groups = new Set(sources.map((s) => s.group));
    if (groups.size !== sources.length) throw new Error('coppice_conflicting_owner');
    for (const [group, credential] of this.#credentials) {
      if (!groups.has(group)) {
        credential.token.fill(0);
        this.#credentials.delete(group);
        this.#retryAfter.delete(group);
      }
    }
    const due = sources.filter((source) => {
      if ((this.#retryAfter.get(source.group) ?? 0) > now) return false;
      const credential = this.#credentials.get(source.group);
      return !credential || !credential.registered || credential.expires <= now + 15;
    });
    if (due.length) {
      const next = due[0];
      this.#retryAfter.set(next.group, now + 6);
      try {
        await this.#renew(next, now);
      } catch (error) {
        const usable = [...this.#credentials.values()].some((c) => c.registered && c.expires > now);
        if (!usable) throw error;
      }
    }
    const active = sources.filter((source) => {
      const credential = this.#credentials.get(source.group);
      return credential?.registered && credential.expires > now;
    });
    if (!active.length) {
      this.#pollOffset = 0;
      return false;
    }
    const start = this.#pollOffset < active.length ? this.#pollOffset : 0;
    const batch = active.slice(start, start + 64);
    const poll = new Uint8Array(1 + 32 * batch.length);
    batch.forEach((source, i) => poll.set(this.#credentials.get(source.group).token, 1 + 32 * i));
    let frame;
    try {
      frame = await this.#wire(poll);
    } finally {
      poll.fill(0);
    }
    this.#pollOffset = start + batch.length < active.length ? start + batch.length : 0;
    if (same(frame, [0])) return this.#pollOffset > 0 || due.length > 1;
    if (frame.length < 2 || frame[1] >= batch.length) throw new Error('coppice_response');
    const source = batch[frame[1]];
    const credential = this.#credentials.get(source.group);
    if (frame[0] === 2 && frame.length === 2) {
      // The relay no longer knows this lease, as after a restart: register it again.
      credential.registered = false;
      this.#retryAfter.set(source.group, now + 1);
      return true;
    }
    if (frame[0] !== 1 || frame.length < 35 || frame.length > MAX_FRAME + 34) throw new Error('coppice_response');
    const reply = await this.#client.ownerRpc(source.owner, frame.subarray(34));
    let response;
    if (reply?.status === 0) response = fromHex(reply.value.ok);
    else if (reply?.status === 1) response = new Uint8Array();
    else throw new Error(`coppice_${reply?.value?.error ?? 'worker_failed'}`);
    const answer = new Uint8Array(1 + 32 + 32 + response.length);
    answer[0] = response.length ? 1 : 2;
    answer.set(credential.token, 1);
    answer.set(frame.subarray(2, 34), 33);
    answer.set(response, 65);
    response.fill(0);
    this.#pending = { bytes: answer, until: now + 14 };
    await this.#finish(now);
    return true;
  }

  /** Run passes until `signal` aborts or `close()`, waiting `idle` ms when there is no work. */
  async run({ signal, idle = 1_500 } = {}) {
    while (!this.#closed && !signal?.aborted) {
      let delay;
      try {
        delay = (await this.pass()) ? 50 : idle;
      } catch {
        if (this.#closed) return;
        delay = 2_000;
      }
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, delay);
        signal?.addEventListener('abort', () => {
          clearTimeout(timer);
          resolve();
        }, { once: true });
      });
    }
  }

  /** Stop hosting and erase tokens and any unsent answer. */
  close() {
    this.#closed = true;
    this.#pending?.bytes.fill(0);
    this.#pending = null;
    for (const credential of this.#credentials.values()) credential.token.fill(0);
    this.#credentials.clear();
  }
}

