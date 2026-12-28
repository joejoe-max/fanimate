# Fanimate ChatGPT relay

A small HTTPS-facing relay for the future ChatGPT Apps connection. It is intentionally separate from the desktop app and never opens an inbound port on a user's computer.

## Current scope

- `GET /health`: health and bridge status.
- `POST /pair`: validates the pairing-code shape, rate-limits attempts by source IP, asks the authenticated desktop bridge to exchange the one-time code, and returns the separate device token.
- `POST /mcp`: MCP Streamable HTTP JSON requests for `initialize`, `tools/list`, `tools/call`, and `ping`. Device bearer token and per-device MCP session are required. Unsupported protocol versions and mismatched session headers are rejected.
- `DELETE /mcp`: closes only the caller's MCP session and requires the device bearer token.
- `DELETE /device`: revokes the caller's device token and all sessions bound to it.
- `/bridge` WebSocket: outbound desktop connection target. The desktop must authenticate with a separately provisioned bridge secret. Relay-to-desktop requests use correlated JSON messages.

## Environment

- `PORT` (default `8787`)
- `FANIMATE_RELAY_BRIDGE_SECRET` (required; long random secret shared with the desktop connector)
- `CORS_ORIGINS` (comma-separated exact origins; leave empty if the deployment does not need browser CORS)

Run with Node.js 22 or newer:

```sh
npm install
npm test
npm start
```

Deploy behind HTTPS. Do not expose this service over plain public HTTP. Keep the bridge secret in the desktop OS credential store, not in project files or source control.

## Desktop bridge wire protocol

1. Connect to `wss://<relay>/bridge`.
2. Send `{"type":"authenticate","secret":"<bridge secret>"}`; wait for `{"type":"ready"}`.
3. Handle `{"type":"request","id":"...","method":"pairing.exchange","params":{"code":"..."}}`. The desktop must call its in-memory `PairingRegistry::exchange` and respond with `{"type":"response","id":"...","result":{"deviceToken":"..."}}`, or an error.
4. Handle `mcp.request` by running the enclosed MCP JSON-RPC request through the same permission-restricted Fanimate MCP server/backend used for local clients, then return its JSON-RPC response in `result`.

The bridge secret is a transport credential; the one-time pairing code is the user's explicit device authorization. Never accept an MCP request directly on the bridge without a successfully paired device token. A future desktop implementation must also bind each device token to its own permission grant and revoke it on unlink.

## Integration status

The relay service is the server-side foundation, not yet a complete end-to-end product. The desktop app does not yet open this WebSocket, securely provision/store the bridge secret, or implement the two bridge request handlers. Device tokens and sessions are currently held in memory, so a relay restart requires devices to pair again. Device unlink is supported by `DELETE /device`, but durable credential storage and automated deployment are still outstanding. Do not configure this as a production ChatGPT app until those pieces and end-to-end tests are complete.
