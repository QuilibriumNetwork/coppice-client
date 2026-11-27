// A loopback server for the browser tests: the client's modules, the WebAssembly module,
// a JSON configuration and a result endpoint. It serves only `.mjs` files under the crate.
import { readFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { crate } from './helpers.mjs';

const TYPES = { '.mjs': 'text/javascript' };

export async function servePages({ wasmPath, config, onResult = () => {}, tls = null, routes = {}, port = 0 }) {
  const handler = (request, response) => {
    const url = new URL(request.url, 'http://127.0.0.1');
    const send = (status, type, body) => {
      response.writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' });
      response.end(body);
    };
    if (url.pathname === '/config') return send(200, 'application/json', JSON.stringify(config()));
    if (routes[url.pathname] && request.method === 'POST') {
      // Test-only services standing in for the application's account service.
      const chunks = [];
      request.on('data', (chunk) => chunks.push(chunk));
      request.on('end', async () => {
        try {
          send(200, 'application/json', JSON.stringify(await routes[url.pathname](JSON.parse(Buffer.concat(chunks).toString('utf8')))));
        } catch (error) {
          send(500, 'text/plain', String(error?.message ?? error));
        }
      });
      return undefined;
    }
    if (url.pathname === '/result' && request.method === 'POST') {
      let body = '';
      request.on('data', (chunk) => { body += chunk; });
      request.on('end', () => {
        onResult(JSON.parse(body));
        send(204, 'text/plain', '');
      });
      return undefined;
    }
    if (url.pathname === '/build/coppice-client.wasm') return send(200, 'application/wasm', readFileSync(wasmPath));
    const page = url.pathname.match(/^\/tests\/([a-z-]+)\.html$/);
    if (page) {
      return send(200, 'text/html', `<!doctype html><meta charset="utf-8"><script type="module" src="/tests/${page[1]}.mjs"></script>`);
    }
    const file = path.resolve(crate, `.${url.pathname}`);
    if (!file.startsWith(crate) || !TYPES[path.extname(file)]) return send(404, 'text/plain', '');
    try {
      return send(200, TYPES[path.extname(file)], readFileSync(file));
    } catch {
      return send(404, 'text/plain', '');
    }
  };
  const server = tls ? https.createServer(tls, handler) : http.createServer(handler);
  await new Promise((resolve) => server.listen(port, '127.0.0.1', resolve));
  const host = tls ? 'https://localhost' : 'http://127.0.0.1';
  return { origin: `${host}:${server.address().port}`, port: server.address().port, close: () => server.close() };
}
