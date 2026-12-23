// cfnat-hub zero-origin-traffic speed test worker (HTTP streaming + native WebSocket)
// Module-scoped 64 KiB pseudo-random buffer (incompressible, ~0 ms CPU per chunk)
const CHUNK_SIZE = 64 * 1024;
const STATIC_CHUNK = (() => {
  const buf = new Uint8Array(CHUNK_SIZE);
  let x = 0x6d2b79f5;
  for (let i = 0; i < CHUNK_SIZE; i += 4) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    buf[i] = x & 0xff;
    buf[i + 1] = (x >>> 8) & 0xff;
    buf[i + 2] = (x >>> 16) & 0xff;
    buf[i + 3] = (x >>> 24) & 0xff;
  }
  return buf;
})();

const DEFAULT_BYTES = 30 * 1024 * 1024; // 30 MiB
const MIN_BYTES = 1 * 1024 * 1024;      // 1 MiB
const MAX_BYTES = 50 * 1024 * 1024;     // 50 MiB
const MAX_DURATION_MS = 15000;          // 15 s

function clampBytes(raw, env) {
  const def = Number(env.DEFAULT_BYTES) || DEFAULT_BYTES;
  const max = Number(env.MAX_BYTES) || MAX_BYTES;
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return Math.min(def, max);
  return Math.max(MIN_BYTES, Math.min(Math.floor(n), max));
}

function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isAuthorized(request, url, env) {
  const expected = (env.SPEED_TOKEN || "").trim();
  if (!expected) return true;
  const headerToken = (request.headers.get("X-Speed-Token") || "").trim();
  const queryToken = (url.searchParams.get("token") || "").trim();
  return timingSafeEqual(headerToken, expected) || timingSafeEqual(queryToken, expected);
}

function handleWebSocket(url, env) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const maxBytes = clampBytes(url.searchParams.get("bytes"), env);
  const maxDurationMs = Number(env.MAX_DURATION_MS) || MAX_DURATION_MS;
  const startedAt = Date.now();
  let sent = 0;
  let closed = false;

  server.addEventListener("close", () => { closed = true; });
  server.addEventListener("error", () => { closed = true; });

  const pump = () => {
    while (!closed && sent < maxBytes && Date.now() - startedAt < maxDurationMs) {
      const remaining = maxBytes - sent;
      const chunk = remaining >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, remaining);
      try {
        server.send(chunk);
        sent += chunk.byteLength;
      } catch {
        closed = true;
        break;
      }
      // Yield briefly in microtask loop to let close events fire cleanly
      if (sent % (1024 * 1024) === 0) {
        setTimeout(pump, 0);
        return;
      }
    }
    if (!closed) {
      closed = true;
      try { server.close(1000, "done"); } catch {}
    }
  };

  setTimeout(pump, 0);
  return new Response(null, { status: 101, webSocket: client });
}

function handleHTTPStream(url, env) {
  const maxBytes = clampBytes(url.searchParams.get("bytes"), env);
  const maxDurationMs = Number(env.MAX_DURATION_MS) || MAX_DURATION_MS;
  const startedAt = Date.now();
  let sent = 0;
  let cancelled = false;

  const stream = new ReadableStream({
    pull(controller) {
      if (cancelled || sent >= maxBytes || Date.now() - startedAt >= maxDurationMs) {
        try { controller.close(); } catch {}
        return;
      }
      const remaining = maxBytes - sent;
      const chunk = remaining >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, remaining);
      sent += chunk.byteLength;
      controller.enqueue(chunk);
    },
    cancel() {
      cancelled = true;
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      "Content-Type": "application/octet-stream",
      "Content-Encoding": "identity",
      "Cache-Control": "no-store, no-transform",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") {
      return new Response(JSON.stringify({ ok: true }), {
        headers: { "Content-Type": "application/json" },
      });
    }
    if (!isAuthorized(request, url, env)) {
      return new Response("Forbidden", { status: 403 });
    }
    const upgrade = (request.headers.get("Upgrade") || "").toLowerCase();
    if (upgrade === "websocket" || url.pathname === "/ws" || url.pathname === "/ws-speed") {
      if (upgrade !== "websocket") {
        return new Response("Expected Upgrade: websocket", { status: 426 });
      }
      return handleWebSocket(url, env);
    }
    return handleHTTPStream(url, env);
  },
};
