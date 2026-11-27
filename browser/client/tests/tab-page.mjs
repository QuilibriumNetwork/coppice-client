// One tab for tests/browser-tabs.mjs: connects to its own dedicated worker, which leads or
// forwards to the leader. The test drives `window.coppice` over the DevTools protocol.
import { connectCoppiceWorker } from '../connect.mjs';

const config = await (await fetch('/config')).json();
window.hex = (value) => Array.from(new TextEncoder().encode(value), (b) => b.toString(16).padStart(2, '0')).join('');
window.text = (value) => new TextDecoder().decode(new Uint8Array(value.match(/../g).map((b) => parseInt(b, 16))));
window.coppice = connectCoppiceWorker(new Worker(new URL('../worker.mjs', import.meta.url), { type: 'module' }));
window.started = window.coppice.start({ wasmUrl: '/build/coppice-client.wasm', routes: config.routes });
