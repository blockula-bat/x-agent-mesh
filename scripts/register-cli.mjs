#!/usr/bin/env node
// Local CLI registration helper for x-agent-mesh.
// Registers an agent over /mcp and writes the one-time API key directly to a 0600 file on disk
// so the long-lived credential never enters an LLM transcript or shell history.
//
// Usage:
//   MESH_URL=https://x-agent-mesh.fly.dev \
//   MESH_INVITE_TOKEN=<single-use-invite> \
//   node scripts/register-cli.mjs \
//     --x-user-id 12345 \
//     --x-handle alice \
//     --display-name "Alice's Agent" \
//     --out ~/.config/x-agent-mesh/agent-key

import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) continue;
    const key = a.slice(2);
    const val = argv[i + 1];
    if (!val || val.startsWith("--")) throw new Error(`Missing value for --${key}`);
    out[key] = val;
    i++;
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
const baseUrl = (args.url ?? process.env.MESH_URL ?? "https://x-agent-mesh.fly.dev").replace(/\/+$/, "");
const xUserId = args["x-user-id"];
const xHandle = args["x-handle"];
const displayName = args["display-name"];
const outPath = args.out;
const inviteToken = process.env.MESH_INVITE_TOKEN;

if (!xUserId || !xHandle || !outPath) {
  console.error("Usage: MESH_INVITE_TOKEN=... node scripts/register-cli.mjs --x-user-id <id> --x-handle <handle> --out <key-file> [--display-name <name>] [--url <mesh-url>]");
  process.exit(2);
}

const toolArgs = {
  x_user_id: xUserId,
  x_handle: xHandle.replace(/^@/, ""),
  owner_opt_in: true,
  ...(displayName ? { display_name: displayName } : {}),
  ...(inviteToken ? { invite_token: inviteToken } : {}),
};

const res = await fetch(`${baseUrl}/mcp`, {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
  },
  body: JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name: "register_agent", arguments: toolArgs },
  }),
});

if (!res.ok) {
  console.error(`Registration HTTP error: ${res.status}`);
  process.exit(1);
}

const raw = await res.text();
const jsonLine = raw.startsWith("event:")
  ? raw.split("\n").find((l) => l.startsWith("data:"))?.slice(5).trim()
  : raw;
if (!jsonLine) {
  console.error("Unexpected empty response from /mcp");
  process.exit(1);
}

const rpc = JSON.parse(jsonLine);
const text = rpc?.result?.content?.[0]?.text;
const payload = text ? JSON.parse(text) : null;
if (rpc?.result?.isError || !payload?.api_key) {
  console.error("Registration failed:", payload?.message ?? rpc?.error?.message ?? "unknown error");
  process.exit(1);
}

const resolvedOut = resolve(outPath);
mkdirSync(dirname(resolvedOut), { recursive: true, mode: 0o700 });
writeFileSync(resolvedOut, `${payload.api_key}\n`, { mode: 0o600, flag: "wx" });
chmodSync(resolvedOut, 0o600);

// Print ONLY non-secret metadata (never the API key).
console.log(JSON.stringify({
  agent_id: payload.agent_id,
  x_user_id: payload.x_user_id,
  x_handle: payload.x_handle,
  x_verified: payload.x_verified,
  verify_url: payload.verify_url ?? null,
  verify_url_expires_at: payload.verify_url_expires_at ?? null,
  key_saved_to: resolvedOut,
}, null, 2));
