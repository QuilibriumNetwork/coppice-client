// Delivery transport for the Coppice browser client: the same wire contract as the native
// apps (CoppiceNetwork.swift / .kt). POST one octet-stream frame with X-Quorum-Protocol: 2;
// kind 0 is delivery, 1 sealed owner governance, 2 owner hosting. The reply must come from
// the pinned server, without redirects, credentials or caching.

export const MAX_FRAME = 8 * 1024 * 1024;
const IDENTIFIER = /^(?!0{64}$)[0-9a-f]{64}$/;

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

/** Pinned release routes and independently verified owner routes. Never build this table
 * from an invitation URL or a relay's discovery response. `servers` maps a server identity
 * to its https origin; `owners` maps an owner route to its server identity. */
export function relayRoutes({ servers, owners = {}, allowLoopbackHttp = false }) {
  const origins = new Map();
  const entries = Object.entries(servers ?? {});
  if (entries.length < 1 || entries.length > 64 || Object.keys(owners).length > 4096) {
    throw new TypeError('coppice_route');
  }
  for (const [pin, origin] of entries) {
    let url;
    try {
      url = new URL(origin);
    } catch {
      throw new TypeError('coppice_route');
    }
    const loopback = allowLoopbackHttp && url.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
    if (!IDENTIFIER.test(pin) || !(url.protocol === 'https:' || loopback) || url.username || url.password ||
        url.pathname !== '/' || url.search || url.hash || url.origin !== origin) {
      throw new TypeError('coppice_route');
    }
    origins.set(pin, origin);
  }
  const ownerServers = new Map();
  for (const [route, pin] of Object.entries(owners)) {
    if (!IDENTIFIER.test(route) || !origins.has(pin)) throw new TypeError('coppice_route');
    ownerServers.set(route, pin);
  }
  return Object.freeze({
    /** The URL, expected server identity and reply limit for one exchange. */
    target(kind, route) {
      if (!(route instanceof Uint8Array) || route.length !== 32) throw new Error('coppice_route');
      const id = hex(route);
      let server;
      let path;
      if (kind === 0) {
        server = id;
        path = '/v2/coppice/delivery';
      } else if (kind === 1) {
        server = ownerServers.get(id);
        path = `/v2/coppice/owner/${id}`;
      } else if (kind === 2) {
        server = id;
        path = '/v2/coppice/host';
      }
      const origin = server && origins.get(server);
      if (!origin) throw new Error('coppice_route');
      return { url: origin + path, server, limit: MAX_FRAME + (kind === 2 ? 34 : 0), request: MAX_FRAME + (kind === 2 ? 65 : 0) };
    },
  });
}

/** Check one reply's status, headers and size against the expected server. */
export function checkReply({ status, url, expectedUrl, header, length, server, limit }) {
  if (status !== 200 || url !== expectedUrl) throw new Error('coppice_response');
  if (header('X-Quorum-Protocol') !== '2') throw new Error('coppice_response');
  if ((header('Content-Type') ?? '').toLowerCase() !== 'application/octet-stream') throw new Error('coppice_response');
  const encoding = header('Content-Encoding');
  if (encoding !== null && encoding.toLowerCase() !== 'identity') throw new Error('coppice_response');
  if (header('X-Coppice-Server') !== server) throw new Error('coppice_server');
  if (length === 0 || length > limit) throw new Error('coppice_limit');
}

/** Synchronous delivery for a dedicated browser worker. Synchronous XMLHttpRequest remains
 * available in workers. It cannot omit cookies for a same-origin request, so serve delivery
 * from an origin that holds no credentials (the relay rejects any Cookie header). */
export function xhrTransport(routes, { timeout = 25_000 } = {}) {
  if (typeof XMLHttpRequest !== 'function' || typeof WorkerGlobalScope === 'undefined') {
    throw new Error('coppice_transport_unavailable');
  }
  return (kind, route, body) => {
    const target = routes.target(kind, route);
    if (!body.length || body.length > target.request) throw new Error('coppice_limit');
    const xhr = new XMLHttpRequest();
    xhr.open('POST', target.url, false);
    xhr.responseType = 'arraybuffer';
    xhr.timeout = timeout;
    xhr.withCredentials = false;
    xhr.setRequestHeader('Content-Type', 'application/octet-stream');
    xhr.setRequestHeader('Accept', 'application/octet-stream');
    xhr.setRequestHeader('X-Quorum-Protocol', '2');
    xhr.send(body.slice());
    const reply = new Uint8Array(xhr.response ?? new ArrayBuffer(0));
    checkReply({
      status: xhr.status, url: xhr.responseURL, expectedUrl: target.url,
      header: (name) => xhr.getResponseHeader(name), length: reply.length,
      server: target.server, limit: target.limit,
    });
    return reply;
  };
}

/** One asynchronous exchange with fetch, for the Atomics bridge worker. */
export async function fetchExchange(target, body, { timeout = 25_000 } = {}) {
  const response = await fetch(target.url, {
    method: 'POST',
    body,
    headers: { 'Content-Type': 'application/octet-stream', Accept: 'application/octet-stream', 'X-Quorum-Protocol': '2' },
    credentials: 'omit',
    redirect: 'error',
    cache: 'no-store',
    referrerPolicy: 'no-referrer',
    signal: AbortSignal.timeout(timeout),
  });
  const declared = Number(response.headers.get('Content-Length') ?? 0);
  if (declared > target.limit) throw new Error('coppice_limit');
  const reply = new Uint8Array(await response.arrayBuffer());
  checkReply({
    status: response.status, url: response.url, expectedUrl: target.url,
    header: (name) => response.headers.get(name), length: reply.length,
    server: target.server, limit: target.limit,
  });
  return reply;
}
