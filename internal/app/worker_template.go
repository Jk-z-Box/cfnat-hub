package app

const cloudflareWorkerTemplate = `// cfnat-hub zero-origin-traffic speed test worker (HTTP + WebSocket)
const CHUNK_SIZE = 64 * 1024;
const STATIC_CHUNK = (() => {
  const buf = new Uint8Array(CHUNK_SIZE);
  let x = 0x6d2b79f5;
  for (let i = 0; i < CHUNK_SIZE; i += 4) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
    buf[i] = x & 0xff; buf[i+1] = (x>>>8)&0xff; buf[i+2] = (x>>>16)&0xff; buf[i+3] = (x>>>24)&0xff;
  }
  return buf;
})();
const DEFAULT_BYTES = 30 * 1024 * 1024, MAX_BYTES = 50 * 1024 * 1024, MAX_DURATION_MS = 15000;
function clampBytes(raw, env) {
  const def = Number(env.DEFAULT_BYTES) || DEFAULT_BYTES, max = Number(env.MAX_BYTES) || MAX_BYTES, n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return Math.min(def, max);
  return Math.max(1024 * 1024, Math.min(Math.floor(n), max));
}
function isAuthorized(req, url, env) {
  const expected = (env.SPEED_TOKEN || "").trim();
  if (!expected) return true;
  const ht = (req.headers.get("X-Speed-Token") || "").trim();
  const qt = (url.searchParams.get("token") || "").trim();
  return ht === expected || qt === expected;
}
function handleWS(url, env) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  const maxBytes = clampBytes(url.searchParams.get("bytes"), env), maxMs = Number(env.MAX_DURATION_MS) || MAX_DURATION_MS;
  const t0 = Date.now(); let sent = 0, closed = false;
  server.addEventListener("close", () => { closed = true; });
  server.addEventListener("error", () => { closed = true; });
  const pump = () => {
    while (!closed && sent < maxBytes && Date.now() - t0 < maxMs) {
      const rem = maxBytes - sent;
      const chunk = rem >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, rem);
      try { server.send(chunk); sent += chunk.byteLength; } catch { closed = true; break; }
      if (sent % (1024 * 1024) === 0) { setTimeout(pump, 0); return; }
    }
    if (!closed) { closed = true; try { server.close(1000, "done"); } catch {} }
  };
  setTimeout(pump, 0);
  return new Response(null, { status: 101, webSocket: client });
}
function handleHTTP(url, env) {
  const maxBytes = clampBytes(url.searchParams.get("bytes"), env), maxMs = Number(env.MAX_DURATION_MS) || MAX_DURATION_MS;
  const t0 = Date.now(); let sent = 0, cancelled = false;
  const stream = new ReadableStream({
    pull(c) {
      if (cancelled || sent >= maxBytes || Date.now() - t0 >= maxMs) { try { c.close(); } catch {} return; }
      const rem = maxBytes - sent;
      const chunk = rem >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, rem);
      sent += chunk.byteLength; c.enqueue(chunk);
    },
    cancel() { cancelled = true; },
  });
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "application/octet-stream", "Content-Encoding": "identity", "Cache-Control": "no-store, no-transform" },
  });
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/healthz") return new Response('{"ok":true}', { headers: { "Content-Type": "application/json" } });
    if (!isAuthorized(req, url, env)) return new Response("Forbidden", { status: 403 });
    const up = (req.headers.get("Upgrade") || "").toLowerCase();
    if (up === "websocket" || url.pathname === "/ws" || url.pathname === "/ws-speed") {
      return up === "websocket" ? handleWS(url, env) : new Response("Expected Upgrade: websocket", { status: 426 });
    }
    return handleHTTP(url, env);
  },
};`
