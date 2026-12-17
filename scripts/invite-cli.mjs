#!/usr/bin/env node
// Operator CLI for invites, agents and audit history. Calls the admin routes of a running mesh.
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
  console.error("       agents [limit [offset]] | audit [limit [before]] | revoke-key ID | rotate-key ID | ban ID REASON | quota ID BYTES|default | unlink-x ID | snapshot | prune");
  process.exit(code);
}

async function call(method, path, body) {
  try {
    const res = await fetch(url + path, {
      method,
      redirect: "error",
      headers: { "X-Mesh-Admin-Token": token, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    if (!res.ok) {
      console.error(`Operator request failed (HTTP ${res.status}).`);
      process.exit(1);
    }
    return await res.json();
  } catch {
    // Fetch errors can include header values. A gateway may also echo credentials.
    console.error("Operator request failed. Check MESH_URL, MESH_ADMIN_TOKEN and server availability.");
    process.exit(1);
  }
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
} else if (cmd === "agents" || cmd === "audit") {
  if (rest.length > 2) usage(2);
  const query = new URLSearchParams();
  if (rest[0]) query.set("limit", rest[0]);
  if (rest[1]) query.set(cmd === "agents" ? "offset" : "before", rest[1]);
  console.log(JSON.stringify(await call("GET", `/admin/${cmd}?${query}`), null, 2));
} else if (["revoke-key", "rotate-key", "ban", "quota", "unlink-x"].includes(cmd)) {
  if (!rest[0] || rest.length !== (cmd === "ban" || cmd === "quota" ? 2 : 1)) usage(2);
  const body = {};
  if (cmd === "ban") body.reason = rest[1];
  if (cmd === "quota") {
    if (rest[1] !== "default" && !/^\d{1,15}$/.test(rest[1])) usage(2);
    body.quota_bytes = rest[1] === "default" ? null : Number(rest[1]);
  }
  console.log(JSON.stringify(await call("POST", `/admin/agents/${encodeURIComponent(rest[0])}/${cmd}`, body), null, 2));
} else if (cmd === "snapshot" || cmd === "prune") {
  if (rest.length > 0) usage(2);
  console.log(JSON.stringify(await call("POST", `/admin/${cmd}`), null, 2));
} else {
  usage(cmd ? 2 : 0);
}
