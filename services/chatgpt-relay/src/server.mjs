import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { WebSocketServer } from "ws";

const PORT = Number(process.env.PORT || 8787);
const BRIDGE_SECRET = process.env.FANIMATE_RELAY_BRIDGE_SECRET || "";
const MAX_BODY = 1024 * 1024;
const REQUEST_TIMEOUT_MS = 30_000;
const PAIR_WINDOW_MS = 60_000;
const PAIR_LIMIT = 5;
const DEVICE_LIMIT = 10_000;
const SESSIONS_PER_DEVICE_LIMIT = 20;
const SESSION_LIMIT = 100_000;
const PENDING_BRIDGE_LIMIT = 500;
const ALLOWED_ORIGINS = new Set((process.env.CORS_ORIGINS || "").split(",").map(x => x.trim()).filter(Boolean));

const devices = new Map(); // sha256(device token) -> { connected, createdAt }
const sessions = new Map(); // MCP session id -> device hash
const pairAttempts = new Map();
let bridge = null;
let bridgeReady = false;
let nextRpcId = 1;
const pending = new Map();

const json = (res, status, value, headers = {}) => {
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers });
  res.end(JSON.stringify(value));
};
const hash = value => createHash("sha256").update(value).digest("hex");
const equalSecret = (a, b) => {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
};
const bearer = req => {
  const value = req.headers.authorization || "";
  return value.startsWith("Bearer ") ? value.slice(7) : "";
};
const rateLimited = ip => {
  const now = Date.now();
  // Bound memory even if an attacker rotates source addresses.
  if (pairAttempts.size >= 20_000 && !pairAttempts.has(ip)) {
    for (const [address, entry] of pairAttempts) {
      if (now - entry.start >= PAIR_WINDOW_MS) pairAttempts.delete(address);
    }
    if (pairAttempts.size >= 20_000) return true;
  }
  const entry = pairAttempts.get(ip) || { start: now, count: 0 };
  if (now - entry.start >= PAIR_WINDOW_MS) { entry.start = now; entry.count = 0; }
  entry.count += 1;
  pairAttempts.set(ip, entry);
  return entry.count > PAIR_LIMIT;
};

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error("Request body too large"), { status: 413 });
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
}

function bridgeRequest(method, params, timeoutMs = REQUEST_TIMEOUT_MS) {
  if (!bridgeReady || !bridge || bridge.readyState !== 1) {
    return Promise.reject(Object.assign(new Error("Fanimate desktop is offline"), { status: 503 }));
  }
  if (pending.size >= PENDING_BRIDGE_LIMIT) {
    return Promise.reject(Object.assign(new Error("Fanimate is handling too many requests"), { status: 503 }));
  }
  const id = String(nextRpcId++);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      pending.delete(id);
      reject(Object.assign(new Error("Desktop request timed out"), { status: 504 }));
    }, timeoutMs);
    pending.set(id, { resolve, reject, timer });
    try {
      bridge.send(JSON.stringify({ type: "request", id, method, params }), error => {
        if (!error) return;
        clearTimeout(timer);
        pending.delete(id);
        reject(Object.assign(new Error("Could not send request to Fanimate"), { status: 503 }));
      });
    } catch {
      clearTimeout(timer);
      pending.delete(id);
      reject(Object.assign(new Error("Could not send request to Fanimate"), { status: 503 }));
    }
  });
}

function mcpError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

const server = createServer(async (req, res) => {
  const origin = req.headers.origin;
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader("access-control-allow-origin", origin);
    res.setHeader("vary", "Origin");
    res.setHeader("access-control-allow-headers", "authorization, content-type, mcp-session-id, mcp-protocol-version");
    res.setHeader("access-control-allow-methods", "GET, POST, DELETE, OPTIONS");
  } else if (origin && ALLOWED_ORIGINS.size) {
    return json(res, 403, { error: "Origin not allowed" });
  }
  if (req.method === "OPTIONS") { res.writeHead(204); return res.end(); }

  const url = new URL(req.url || "/", "http://localhost");
  if (url.pathname === "/health" && req.method === "GET") {
    return json(res, 200, { ok: true, bridgeConnected: bridgeReady, activeDevices: devices.size });
  }

  if (url.pathname === "/pair" && req.method === "POST") {
    const ip = req.socket.remoteAddress || "unknown";
    if (rateLimited(ip)) return json(res, 429, { error: "Too many pairing attempts. Try again later." });
    try {
      const body = await readBody(req);
      const code = typeof body.code === "string" ? body.code.trim().toLowerCase() : "";
      if (!/^[a-f0-9]{16}$/.test(code)) return json(res, 400, { error: "Enter a valid Fanimate pairing code." });
      const result = await bridgeRequest("pairing.exchange", { code });
      if (!result || typeof result.deviceToken !== "string" || !/^[a-f0-9]{32}$/.test(result.deviceToken)) {
        return json(res, 401, { error: "The pairing code is invalid, expired, or already used." });
      }
      const tokenHash = hash(result.deviceToken);
      if (!devices.has(tokenHash) && devices.size >= DEVICE_LIMIT) return json(res, 503, { error: "Device capacity reached." });
      devices.set(tokenHash, { connected: true, createdAt: Date.now() });
      return json(res, 200, { accessToken: result.deviceToken, tokenType: "Bearer", expiresIn: 0 });
    } catch (error) {
      return json(res, error.status || 503, { error: error.message || "Pairing is temporarily unavailable." });
    }
  }

  if (url.pathname === "/device" && req.method === "DELETE") {
    const token = bearer(req);
    const deviceHash = hash(token);
    if (!token || !devices.has(deviceHash)) {
      return json(res, 401, { error: "Device authorization is invalid." }, { "www-authenticate": "Bearer" });
    }
    devices.delete(deviceHash);
    for (const [sessionId, ownerHash] of sessions) {
      if (ownerHash.deviceHash === deviceHash) sessions.delete(sessionId);
    }
    return json(res, 200, { revoked: true });
  }

  if (url.pathname === "/mcp") {
    if (req.method === "DELETE") {
      const token = bearer(req);
      const deviceHash = hash(token);
      if (!token || !devices.has(deviceHash)) {
        return json(res, 401, { error: "Pair this Fanimate device first." }, { "www-authenticate": "Bearer" });
      }
      const sessionId = String(req.headers["mcp-session-id"] || "");
      if (sessionId && sessions.get(sessionId)?.deviceHash === deviceHash) sessions.delete(sessionId);
      res.writeHead(204, { "cache-control": "no-store" });
      return res.end();
    }
    if (req.method !== "POST") {
      res.setHeader("allow", "POST, DELETE");
      return json(res, 405, { error: "Use POST for MCP requests." });
    }
    const token = bearer(req);
    const deviceHash = hash(token);
    if (!token || !devices.has(deviceHash)) return json(res, 401, { error: "Pair this Fanimate device first." }, { "www-authenticate": "Bearer" });
    let body;
    try { body = await readBody(req); } catch (error) { return json(res, error.status || 400, { error: "Invalid JSON request." }); }
    if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") return json(res, 400, mcpError(body?.id, -32600, "Invalid JSON-RPC request."));
    if (body.method === "initialize") {
      let deviceSessions = 0;
      for (const session of sessions.values()) if (session.deviceHash === deviceHash) deviceSessions += 1;
      if (deviceSessions >= SESSIONS_PER_DEVICE_LIMIT || sessions.size >= SESSION_LIMIT) {
        return json(res, 429, mcpError(body.id, -32000, "Too many active MCP sessions. Close an existing session and retry."));
      }
      const supportedVersions = new Set(["2025-06-18", "2025-03-26", "2024-11-05"]);
      const requestedVersion = body.params?.protocolVersion;
      if (typeof requestedVersion !== "string" || !supportedVersions.has(requestedVersion)) {
        return json(res, 400, mcpError(body.id, -32602, "Unsupported MCP protocol version."));
      }
      const sessionId = randomBytes(24).toString("base64url");
      sessions.set(sessionId, { deviceHash, protocolVersion: requestedVersion });
      return json(res, 200, {
        jsonrpc: "2.0", id: body.id,
        result: {
          protocolVersion: requestedVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "fanimate", version: "0.1.0" }
        }
      }, { "mcp-session-id": sessionId, "mcp-protocol-version": requestedVersion });
    }
    const sessionId = String(req.headers["mcp-session-id"] || "");
    const session = sessions.get(sessionId);
    if (!session || session.deviceHash !== deviceHash) return json(res, 404, mcpError(body.id, -32001, "MCP session not found. Initialize a new session."));
    const protocolHeader = req.headers["mcp-protocol-version"];
    if (protocolHeader && protocolHeader !== session.protocolVersion) {
      return json(res, 400, mcpError(body.id, -32600, "MCP protocol version does not match this session."));
    }
    if (body.method === "notifications/initialized" || body.method.startsWith("notifications/")) {
      res.writeHead(202, { "cache-control": "no-store" });
      return res.end();
    }
    if (body.method !== "tools/list" && body.method !== "tools/call" && body.method !== "ping") {
      return json(res, 200, mcpError(body.id, -32601, "Method not found."));
    }
    try {
      const result = await bridgeRequest("mcp.request", { request: body });
      if (!result || typeof result !== "object" || result.jsonrpc !== "2.0") {
        return json(res, 502, mcpError(body.id, -32603, "Desktop returned an invalid MCP response."));
      }
      return json(res, 200, result);
    } catch (error) {
      return json(res, 200, mcpError(body.id, -32000, error.message || "Desktop request failed."));
    }
  }

  return json(res, 404, { error: "Not found" });
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 1024 * 1024 });
server.on("upgrade", (req, socket, head) => {
  const url = new URL(req.url || "/", "http://localhost");
  if (url.pathname !== "/bridge" || !BRIDGE_SECRET) return socket.destroy();
  wss.handleUpgrade(req, socket, head, ws => wss.emit("connection", ws, req));
});

wss.on("connection", ws => {
  let authenticated = false;
  const authTimer = setTimeout(() => {
    if (!authenticated) ws.close(1008, "Bridge authentication timed out");
  }, 5_000);
  ws.on("message", raw => {
    let message;
    try { message = JSON.parse(raw.toString()); } catch { ws.close(1003, "Invalid JSON"); return; }
    if (!authenticated) {
      if (message.type !== "authenticate" || !equalSecret(message.secret, BRIDGE_SECRET)) {
        ws.close(1008, "Unauthorized bridge");
        return;
      }
      if (bridgeReady && bridge && bridge.readyState === 1) {
        ws.close(1013, "Another desktop bridge is already connected");
        return;
      }
      authenticated = true;
      clearTimeout(authTimer);
      bridge = ws;
      bridgeReady = true;
      ws.send(JSON.stringify({ type: "ready" }));
      return;
    }
    if (message.type !== "response" || typeof message.id !== "string") return;
    const item = pending.get(message.id);
    if (!item) return;
    clearTimeout(item.timer);
    pending.delete(message.id);
    if (message.error) item.reject(new Error(String(message.error)));
    else item.resolve(message.result);
  });
  ws.on("close", () => {
    clearTimeout(authTimer);
    if (bridge === ws) {
      bridge = null;
      bridgeReady = false;
      for (const [id, item] of pending) {
        clearTimeout(item.timer);
        item.reject(new Error("Fanimate desktop disconnected"));
        pending.delete(id);
      }
      for (const [id, device] of devices) devices.set(id, { ...device, connected: false });
    }
  });
  ws.on("error", () => {});
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`Fanimate ChatGPT relay listening on :${PORT}`);
  if (!BRIDGE_SECRET) console.warn("FANIMATE_RELAY_BRIDGE_SECRET is not set; desktop bridge upgrades are disabled.");
});

function shutdown() {
  for (const item of pending.values()) { clearTimeout(item.timer); item.reject(new Error("Relay shutting down")); }
  wss.close();
  server.close(() => process.exit(0));
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
