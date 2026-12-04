import assert from 'node:assert/strict';

export async function checkout() {
  assert.equal(process.env.WARDEN_RUNTIME_MODE, 'chromium-pool');
  const ws = new WebSocket(process.env.WARDEN_CDP_WS_URL);
  await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
  const pending = new Map();
  let sequence = 0;
  function abort(reason) {
    for (const {reject} of pending.values()) reject(Error(reason));
    pending.clear();
  }
  ws.onclose = () => abort('CDP connection closed');
  ws.onmessage = event => {
    const msg = JSON.parse(event.data);
    if (msg.method === 'Inspector.targetCrashed') abort('Renderer crashed');
    if (!pending.has(msg.id)) return;
    const {resolve,reject} = pending.get(msg.id);
    pending.delete(msg.id);
    if (msg.error) reject(Error(JSON.stringify(msg.error)));
    else resolve(msg.result);
  };
  const call = (method, params, sessionId) => new Promise((resolve, reject) => {
    const id = ++sequence;
    pending.set(id, {resolve, reject});
    ws.send(JSON.stringify({id, method, params, sessionId}));
  });
  return {call, ws};
}
