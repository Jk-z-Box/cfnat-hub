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

const DEFAULT_BYTES = 30 * 1024 * 1024;       // 30 MiB (HTTP / legacy WS)
const MIN_BYTES = 1 * 1024 * 1024;            // 1 MiB
const MAX_BYTES = 50 * 1024 * 1024;           // 50 MiB (HTTP / legacy WS)
const WS_CREDIT_DEFAULT_BYTES = 100 * 1024 * 1024; // 100 MiB (credit flow-controlled WS)
const WS_CREDIT_MAX_BYTES = 150 * 1024 * 1024;     // 150 MiB
const WS_INITIAL_CREDITS = 2 * 1024 * 1024;   // 2 MiB in-flight window
const WS_ACK_STEP = 512 * 1024;               // 512 KiB per ACK message
const WS_YIELD_STEP = 512 * 1024;             // yield to event loop every 512 KiB
const WS_IDLE_TIMEOUT_MS = 5000;              // 5 s idle watchdog
const WS_LEGACY_BURST_BYTES = 256 * 1024;     // 4 x 64 KiB per 10ms (~25 MB/s cap for legacy clients)
const WS_LEGACY_INTERVAL_MS = 10;
const MAX_DURATION_MS = 15000;                // 15 s hard deadline

function clampBytes(raw, env, fallbackDefault = DEFAULT_BYTES, fallbackMax = MAX_BYTES) {
  const def = Number(env.DEFAULT_BYTES) || fallbackDefault;
  const max = Number(env.MAX_BYTES) || fallbackMax;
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

function handleWebSocket(request, url, env) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  const useCredit =
    (request.headers.get("X-Speed-Flow") || "").toLowerCase() === "credit" ||
    url.searchParams.get("flow") === "credit";

  const maxBytes = useCredit
    ? clampBytes(url.searchParams.get("bytes"), env, WS_CREDIT_DEFAULT_BYTES, WS_CREDIT_MAX_BYTES)
    : clampBytes(url.searchParams.get("bytes"), env, DEFAULT_BYTES, MAX_BYTES);
  const maxDurationMs = Number(env.MAX_DURATION_MS) || MAX_DURATION_MS;
  const startedAt = Date.now();
  let sent = 0;
  let closed = false;
  let pumpScheduled = false;
  let deadlineTimer = null;
  let idleTimer = null;
  let credits = WS_INITIAL_CREDITS;

  const clearTimers = () => {
    if (deadlineTimer !== null) {
      clearTimeout(deadlineTimer);
      deadlineTimer = null;
    }
    if (idleTimer !== null) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
  };

  const finish = () => {
    if (closed) return;
    closed = true;
    clearTimers();
    try { server.close(1000, "done"); } catch {}
  };

  const resetIdle = () => {
    if (!useCredit || closed) return;
    if (idleTimer !== null) clearTimeout(idleTimer);
    idleTimer = setTimeout(finish, WS_IDLE_TIMEOUT_MS);
  };

  server.addEventListener("close", () => {
    closed = true;
    clearTimers();
  });
  server.addEventListener("error", () => {
    closed = true;
    clearTimers();
  });

  if (useCredit) {
    const schedulePump = () => {
      if (closed || pumpScheduled) return;
      pumpScheduled = true;
      setTimeout(() => {
        pumpScheduled = false;
        pumpCredit();
      }, 0);
    };

    const pumpCredit = () => {
      let burst = 0;
      while (!closed && sent < maxBytes && credits > 0 && Date.now() - startedAt < maxDurationMs) {
        const remaining = Math.min(maxBytes - sent, credits);
        const chunk = remaining >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, remaining);
        try {
          server.send(chunk);
          sent += chunk.byteLength;
          credits -= chunk.byteLength;
          burst += chunk.byteLength;
        } catch {
          closed = true;
          clearTimers();
          return;
        }
        if (burst >= WS_YIELD_STEP) {
          schedulePump();
          return;
        }
      }
      if (!closed && (sent >= maxBytes || Date.now() - startedAt >= maxDurationMs)) {
        finish();
      }
    };

    server.addEventListener("message", () => {
      if (closed) return;
      credits = Math.min(WS_INITIAL_CREDITS, credits + WS_ACK_STEP);
      resetIdle();
      schedulePump();
    });

    deadlineTimer = setTimeout(finish, maxDurationMs);
    resetIdle();
    schedulePump();
  } else {
    // Legacy paced fallback for v1.4.0 clients without X-Speed-Flow: credit
    const pumpLegacy = () => {
      let burst = 0;
      while (!closed && sent < maxBytes && Date.now() - startedAt < maxDurationMs && burst < WS_LEGACY_BURST_BYTES) {
        const remaining = Math.min(maxBytes - sent, WS_LEGACY_BURST_BYTES - burst);
        const chunk = remaining >= CHUNK_SIZE ? STATIC_CHUNK : STATIC_CHUNK.subarray(0, remaining);
        try {
          server.send(chunk);
          sent += chunk.byteLength;
          burst += chunk.byteLength;
        } catch {
          closed = true;
          clearTimers();
          return;
        }
      }
      if (!closed && sent < maxBytes && Date.now() - startedAt < maxDurationMs) {
        setTimeout(pumpLegacy, WS_LEGACY_INTERVAL_MS);
      } else {
        finish();
      }
    };

    deadlineTimer = setTimeout(finish, maxDurationMs);
    setTimeout(pumpLegacy, 0);
  }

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
      return handleWebSocket(request, url, env);
    }
    return handleHTTPStream(url, env);
  },
};
