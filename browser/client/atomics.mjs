// A synchronous transport over fetch: a helper thread performs each exchange while the
// SDK's thread waits on a SharedArrayBuffer. Node always has SharedArrayBuffer; a browser
// needs cross-origin isolation (COOP/COEP). Unlike synchronous XMLHttpRequest, fetch can
// refuse redirects and omit credentials for every origin.
import { MAX_FRAME } from './transport.mjs';

const DATA = 32;
const ERRORS = ['coppice_transport_unavailable', 'coppice_response', 'coppice_server', 'coppice_limit', 'coppice_route'];

/** Create the synchronous exchange function. `routes` comes from `relayRoutes`. */
export async function atomicsTransport(routes, { timeout = 25_000 } = {}) {
  const shared = new SharedArrayBuffer(DATA + MAX_FRAME + 64);
  const control = new Int32Array(shared, 0, 8);
  const data = new Uint8Array(shared, DATA);
  const url = new URL('./exchange-worker.mjs', import.meta.url);
  let worker;
  if (typeof process !== 'undefined' && process.versions?.node) {
    const { Worker } = await import('node:worker_threads');
    worker = new Worker(url, { workerData: { shared, timeout } });
    worker.unref();
  } else {
    if (!globalThis.crossOriginIsolated) throw new Error('coppice_transport_unavailable');
    worker = new Worker(url, { type: 'module' });
    worker.postMessage({ shared, timeout });
  }
  let sequence = 0;
  const exchange = (kind, route, body) => {
    const target = routes.target(kind, route);
    if (!body.length || body.length > target.request) throw new Error('coppice_limit');
    sequence = (sequence % 0x7fffffff) + 1;
    const mine = sequence;
    const previous = Atomics.load(control, 0);
    worker.postMessage({ sequence: mine, target, body: body.slice() });
    const deadline = Date.now() + timeout + 2_000;
    let seen = previous;
    while (seen !== mine) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw new Error('coppice_transport_unavailable');
      Atomics.wait(control, 0, seen, remaining);
      seen = Atomics.load(control, 0);
    }
    const status = Atomics.load(control, 1);
    const length = Atomics.load(control, 2);
    if (status !== 0) throw new Error(ERRORS[status - 1] ?? 'coppice_transport_unavailable');
    if (length <= 0 || length > target.limit) throw new Error('coppice_limit');
    return data.slice(0, length);
  };
  exchange.close = () => worker.terminate();
  return exchange;
}
