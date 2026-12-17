#!/usr/bin/env node
// Operator CLI for single-use invites. Calls the admin routes of a running mesh.
//
//   MESH_ADMIN_TOKEN=... node scripts/invite-cli.mjs mint [--x-user-id ID] [--x-handle HANDLE] [--note TEXT] [--expires-in-days N]
//   MESH_ADMIN_TOKEN=... node scripts/invite-cli.mjs list
//   MESH_ADMIN_TOKEN=... node scripts/invite-cli.mjs revoke <invite-id>
//
// MESH_URL defaults to https://x-agent-mesh.fly.dev. The operator token is read from the
// environment only, never from an argument (arguments show up in process lists and shell history).


const url = (process.env.MESH_URL || "https://x-agent-mesh.fly.dev").replace(/\/+$/, "");
const token = process.env.MESH_ADMIN_TOKEN || "";

function usage(code) {
  console.error("usage: MESH_ADMIN_TOKEN=... node scripts/invite-cli.mjs mint [--x-user-id ID] [--x-handle HANDLE] [--note TEXT] [--expires-in-days N]\n       MESH_ADMIN_TOKEN=... node scripts/invite-cli.mjs list\n       MESH_ADMIN_TOKEN=... node scripts/invite-cli.mjs revoke <invite-id>");
  process.exit(code);
}

async function call(method, path, body) {
  const res = await fetch(url + path, {
    method,
    headers: { "X-Mesh-Admin-Token": token, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
  const text = await res.text();
  let parsed = text;
  try {
    parsed = JSON.parse(text);
  } catch {
    /* not JSON */
  }
  if (!res.ok) {
    console.error(`HTTP ${res.status}: ${typeof parsed === "string" ? parsed : JSON.stringify(parsed)}`);
    process.exit(1);
  }
  return parsed;
}

const [cmd, ...rest] = process.argv.slice(2);
if (!token) {
  console.error("Set MESH_ADMIN_TOKEN (the operator token) in the environment.");
  process.exit(2);
}

if (cmd === "mint") {
  const body = {};
  for (let i = 0; i < rest.length; i += 2) {
    const flag = rest[i] ?? "";
    const value = rest[i + 1];
    const key = ({ "--x-user-id": "x_user_id", "--x-handle": "x_handle", "--note": "note", "--expires-in-days": "expires_in_days" } )[flag];
    if (!key || value === undefined) usage(2);
    body[key] = key === "expires_in_days" ? Number(value) : value;
  }
  console.log(JSON.stringify(await call("POST", "/admin/invites", body), null, 2));
} else if (cmd === "list") {
  console.log(JSON.stringify(await call("GET", "/admin/invites"), null, 2));
} else if (cmd === "revoke") {
  if (!rest[0]) usage(2);
  console.log(JSON.stringify(await call("POST", `/admin/invites/${encodeURIComponent(rest[0])}/revoke`), null, 2));
} else {
  usage(cmd ? 2 : 0);
}
