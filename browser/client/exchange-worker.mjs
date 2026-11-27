// The helper thread for atomics.mjs. It performs one fetch per message and publishes the
// reply only for the most recent request, so a late reply cannot overwrite a newer one.
import { fetchExchange } from './transport.mjs';

const DATA = 32;
const CODES = new Map([
  ['coppice_response', 2], ['coppice_server', 3], ['coppice_limit', 4], ['coppice_route', 5],
]);
let control;
let data;
let timeout = 25_000;
let latest = 0;

function publish(sequence, status, reply) {
  if (sequence !== latest) return;
  if (reply) data.set(reply);
  Atomics.store(control, 1, status);
  Atomics.store(control, 2, reply ? reply.length : 0);
  Atomics.store(control, 0, sequence);
  Atomics.notify(control, 0);
}

async function handle({ sequence, target, body }) {
  latest = sequence;
  try {
    const reply = await fetchExchange(target, body, { timeout });
    publish(sequence, 0, reply);
  } catch (error) {
    publish(sequence, CODES.get(error?.message) ?? 1, null);
  }
}

function start(setup) {
  control = new Int32Array(setup.shared, 0, 8);
  data = new Uint8Array(setup.shared, DATA);
  timeout = setup.timeout ?? timeout;
}

if (typeof process !== 'undefined' && process.versions?.node) {
  const { parentPort, workerData } = await import('node:worker_threads');
  start(workerData);
  parentPort.on('message', handle);
} else {
  self.onmessage = ({ data: message }) => {
    if (!control) start(message);
    else handle(message);
  };
}
