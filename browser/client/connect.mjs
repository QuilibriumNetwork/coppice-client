// Page-side proxy for worker.mjs. Every method returns a promise of the same reply the
// desktop host returns, `{status, value}`, or rejects with a sanitized `coppice_*` code.
// Any number of tabs can connect at once; one worker leads and the others forward to it.
// A request in flight when the leading tab closes rejects with `coppice_leader_changed`;
// reopen handles (they belong to one leadership term) and retry it explicitly.
export function connectCoppiceWorker(worker) {
  let next = 1;
  const pending = new Map();
  worker.addEventListener('message', ({ data }) => {
    const entry = pending.get(data?.id);
    if (!entry) return;
    pending.delete(data.id);
    if (data.error) entry.reject(new Error(data.error));
    else entry.resolve(data.value);
  });
  worker.addEventListener('error', () => {
    for (const entry of pending.values()) entry.reject(new Error('coppice_worker_failed'));
    pending.clear();
  });
  const invoke = (method, ...args) => new Promise((resolve, reject) => {
    const id = next++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, method, args });
  });
  return Object.freeze({
    /** `{wasmUrl, routes: {servers, owners}, directory?, keyring?, transport?}`; resolves
     * `{role}`, `leader` or `follower`. Every tab of an origin must pass the same options. */
    start: (options) => invoke('start', options),
    /** `{role, leader}`: this worker's role, and whether the leader is this worker. */
    role: () => invoke('role'),
    /** Open handle tokens of the current leadership term, for any tab of the origin. */
    handles: () => invoke('handles'),
    request: (request) => invoke('request', request),
    capabilities: () => invoke('capabilities'),
    probe: (kind, slot) => invoke('probe', kind, slot),
    identity: (command) => invoke('identity', command),
    open: (kind, slot, config) => invoke('open', kind, slot, config),
    call: (handle, command) => invoke('call', handle, command),
    accountRequest: (handle, metadata, body) => invoke('accountRequest', handle, metadata, body),
    ownerRpc: (handle, body) => invoke('ownerRpc', handle, body),
    close: (handle) => invoke('close', handle),
    /** One kind-2 owner-hosting frame to the pinned relay `route`; see owner-host.mjs. */
    hostExchange: (route, bytes) => invoke('hostExchange', route, bytes),
    /** Owner proposals the policy denied for lack of approval, for the page to review. */
    approvals: () => invoke('approvals'),
    /** Approve one exact owner proposal after the page's own consent flow, then resume the
     * denied work (`resume_inventory`, `resume_change`). */
    approve: (proposal) => invoke('approve', proposal),
    stop: () => invoke('stop'),
  });
}
