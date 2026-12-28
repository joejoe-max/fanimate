import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { WebSocket } from "ws";

const secret = "test-bridge-secret-that-is-long-enough";
const deviceToken = "0123456789abcdef0123456789abcdef";
const port = 20_000 + (process.pid % 20_000);
const base = `http://127.0.0.1:${port}`;

async function waitForHealth(child) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (child.exitCode !== null) throw new Error("Relay exited before becoming ready");
    try {
      const response = await fetch(`${base}/health`);
      if (response.ok) return;
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error("Relay did not become ready");
}

test("relay pairs a device, binds MCP sessions, and supports revocation", async () => {
  const child = spawn(process.execPath, ["src/server.mjs"], {
    cwd: new URL("..", import.meta.url),
    env: { ...process.env, PORT: String(port), FANIMATE_RELAY_BRIDGE_SECRET: secret, CORS_ORIGINS: "" },
    stdio: ["ignore", "ignore", "pipe"]
  });
  let bridge;
  try {
    await waitForHealth(child);
    bridge = new WebSocket(`ws://127.0.0.1:${port}/bridge`);
    await once(bridge, "open");
    const messages = [];
    bridge.on("message", raw => {
      const message = JSON.parse(raw.toString());
      messages.push(message);
      if (message.type !== "request") return;
      const result = message.method === "pairing.exchange"
        ? { deviceToken }
        : message.method === "mcp.request"
          ? { jsonrpc: "2.0", id: message.params.request.id, result: { tools: [] } }
          : null;
      bridge.send(JSON.stringify({ type: "response", id: message.id, result }));
    });
    bridge.send(JSON.stringify({ type: "authenticate", secret }));
    for (let i = 0; i < 30 && !messages.some(message => message.type === "ready"); i += 1) {
      await new Promise(resolve => setTimeout(resolve, 20));
    }
    assert.ok(messages.some(message => message.type === "ready"), "bridge authenticates");

    const paired = await fetch(`${base}/pair`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "0123456789abcdef" })
    });
    assert.equal(paired.status, 200);
    const { accessToken } = await paired.json();
    assert.equal(accessToken, deviceToken);

    const auth = { authorization: `Bearer ${accessToken}`, "content-type": "application/json" };
    const initialized = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: auth,
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "initialize",
        params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } }
      })
    });
    assert.equal(initialized.status, 200);
    const sessionId = initialized.headers.get("mcp-session-id");
    assert.ok(sessionId);

    const listed = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...auth, "mcp-session-id": sessionId, "mcp-protocol-version": "2025-06-18" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })
    });
    assert.equal(listed.status, 200);
    assert.deepEqual((await listed.json()).result.tools, []);

    const wrongVersion = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...auth, "mcp-session-id": sessionId, "mcp-protocol-version": "2024-11-05" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" })
    });
    assert.equal(wrongVersion.status, 400);

    const revoked = await fetch(`${base}/device`, { method: "DELETE", headers: auth });
    assert.equal(revoked.status, 200);
    assert.deepEqual(await revoked.json(), { revoked: true });

    const denied = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { ...auth, "mcp-session-id": sessionId },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/list" })
    });
    assert.equal(denied.status, 401);
  } finally {
    bridge?.close();
    child.kill("SIGTERM");
    await once(child, "exit");
  }
});
