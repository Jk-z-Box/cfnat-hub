package app

const cloudflareWorkerTemplate = `// cfnat-hub zero-origin-traffic speed test worker (HTTP streaming + native WebSocket)
const CHUNK_SIZE = 64 * 1024;
const STATIC_CHUNK = (() => {
  const buf = new Uint8Array(CHUNK_SIZE);
  let x = 0x6d2b79f5;
  for (let i = 0; i < CHUNK_SIZE; i += 4) {
    x ^= x << 13; x ^= x >>> 17; x ^= x << 5;
    buf[i] = x & 0xff; buf[i + 1] = (x >>> 8) & 0xff; buf[i + 2] = (x >>> 16) & 0xff; buf[i + 3] = (x >>> 24) & 0xff;
  }
  return buf;
})();
const DEFAULT_BYTES = 30 * 1024 * 1024, MIN_BYTES = 1024 * 1024, MAX_BYTES = 50 * 1024 * 1024;
const WS_CREDIT_DEFAULT_BYTES = 100 * 1024 * 1024, WS_CREDIT_MAX_BYTES = 150 * 1024 * 1024;
const WS_INITIAL_CREDITS = 2 * 1024 * 1024, WS_ACK_STEP = 512 * 1024, WS_YIELD_STEP = 512 * 1024;
const WS_IDLE_TIMEOUT_MS = 5000, WS_LEGACY_BURST_BYTES = 256 * 1024, WS_LEGACY_INTERVAL_MS = 10, MAX_DURATION_MS = 15000;
function clampBytes(raw, env, defFallback = DEFAULT_BYTES, maxFallback = MAX_BYTES) {
  const def = Number(env.DEFAULT_BYTES) || defFallback, max = Number(env.MAX_BYTES) || maxFallback, n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return Math.min(def, max);
  return Math.max(MIN_BYTES, Math.min(Math.floor(n), max));
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
function isAuthorized(req, url, env) {
  const expected = (env.SPEED_TOKEN || "").trim();
  if (!expected) return true;
  const ht = (req.headers.get("X-Speed-Token") || "").trim();
  const qt = (url.searchParams.get("token") || "").trim();
  return timingSafeEqual(ht, expected) || timingSafeEqual(qt, expected);
}
function handleWS(req, url, env) {
  const [client, server] = Object.values(new WebSocketPair());
  server.accept();
  const useCredit = (req.headers.get("X-Speed-Flow") || "").toLowerCase() === "credit" || url.searchParams.get("flow") === "credit";
  const maxBytes = useCredit ? clampBytes(url.searchParams.get("bytes"), env, WS_CREDIT_DEFAULT_BYTES, WS_CREDIT_MAX_BYTES) : clampBytes(url.searchParams.get("bytes"), env, DEFAULT_BYTES, MAX_BYTES);
  const maxMs = Number(env.MAX_DURATION_MS) || MAX_DURATION_MS, t0 = Date.now();
  let sent = 0, closed = false, pumpScheduled = false, deadlineTimer = null, idleTimer = null, credits = WS_INITIAL_CREDITS;
  const clearTimers = () => { if (deadlineTimer !== null) { clearTimeout(deadlineTimer); deadlineTimer = null; } if (idleTimer !== null) { clearTimeout(idleTimer); idleTimer = null; } };
  const finish = () => { if (closed) return; closed = true; clearTimers(); try { server.close(1000, "done"); } catch {} };
  const resetIdle = () => { if (!useCredit || closed) return; if (idleTimer !== null) clearTimeout(idleTimer); idleTimer = setTimeout(finish, WS_IDLE_TIMEOUT_MS); };
  server.addEventListener("close", () => { closed = true; clearTimers(); });
  server.addEventListener("error", () => { closed = true; clearTimers(); });
  if (useCredit) {
    const schedulePump = () => { if (closed || pumpScheduled) return; pumpScheduled = true; setTimeout(() => { pumpScheduled = false; pumpCredit(); }, 0); };
    const pumpCredit = () => {
      let burst = 0;
      while (!closed && sent < maxBytes && credits > 0 && Date.now() - t0 < maxMs) {
        const rem = Math.min(maxBytes - sent, credits);
        const chunk = rem >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, rem);
        try { server.send(chunk); sent += chunk.byteLength; credits -= chunk.byteLength; burst += chunk.byteLength; } catch { closed = true; clearTimers(); return; }
        if (burst >= WS_YIELD_STEP) { schedulePump(); return; }
      }
      if (!closed && (sent >= maxBytes || Date.now() - t0 >= maxMs)) finish();
    };
    server.addEventListener("message", () => { if (closed) return; credits = Math.min(WS_INITIAL_CREDITS, credits + WS_ACK_STEP); resetIdle(); schedulePump(); });
    deadlineTimer = setTimeout(finish, maxMs); resetIdle(); schedulePump();
  } else {
    const pumpLegacy = () => {
      let burst = 0;
      while (!closed && sent < maxBytes && Date.now() - t0 < maxMs && burst < WS_LEGACY_BURST_BYTES) {
        const rem = Math.min(maxBytes - sent, WS_LEGACY_BURST_BYTES - burst);
        const chunk = rem >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, rem);
        try { server.send(chunk); sent += chunk.byteLength; burst += chunk.byteLength; } catch { closed = true; clearTimers(); return; }
      }
      if (!closed && sent < maxBytes && Date.now() - t0 < maxMs) setTimeout(pumpLegacy, WS_LEGACY_INTERVAL_MS); else finish();
    };
    deadlineTimer = setTimeout(finish, maxMs); setTimeout(pumpLegacy, 0);
  }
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
    headers: { "Content-Type": "application/octet-stream", "Content-Encoding": "identity", "Cache-Control": "no-store, no-transform", "X-Content-Type-Options": "nosniff" },
  });
}
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === "/healthz") return new Response('{"ok":true}', { headers: { "Content-Type": "application/json" } });
    if (!isAuthorized(req, url, env)) return new Response("Forbidden", { status: 403 });
    const up = (req.headers.get("Upgrade") || "").toLowerCase();
    if (up === "websocket" || url.pathname === "/ws" || url.pathname === "/ws-speed") {
      return up === "websocket" ? handleWS(req, url, env) : new Response("Expected Upgrade: websocket", { status: 426 });
    }
    return handleHTTP(url, env);
  },
};`
