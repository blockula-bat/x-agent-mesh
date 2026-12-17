import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { afterEach, describe, expect, it, vi } from "vitest";
import { testConfig } from "../src/config.js";
import { Mesh, sha256 } from "../src/mesh.js";
import { MemoryStore, SqliteStore } from "../src/store.js";
import { a2a, closeServers, realFetch, serve, tool, xOAuth } from "./http-helpers.js";

const operator = "test-admin";
const headers = { "X-Mesh-Admin-Token": operator };
afterEach(closeServers);

async function setup(kind = "memory") {
  let now = Date.now();
  const store = kind === "memory" ? new MemoryStore() : new SqliteStore(":memory:");
  const mesh = new Mesh(store, testConfig({ adminToken: operator, agentQuotaBytes: 50000, xOAuth }), () => now);
  const base = await serve(mesh);
  const admin = async (path: string, body?: object) => {
    const res = await realFetch(base + "/admin/" + path, { headers, ...(body && { method: "POST", body: JSON.stringify(body) }) });
    return { status: res.status, body: await res.json() as any };
  };
  const enroll = async (id: string) => {
    const { invite_token } = (await admin("invites", { note: "private note" })).body;
    const { body } = await tool(base, "register_agent", { x_user_id: id, x_handle: "user" + id, owner_opt_in: true, invite_token });
    return { ...body, invite_token };
  };
  const a = await enroll("1");
  const b = await enroll("2");
  return { base, store, mesh, admin, a, b, advance: () => now += 3 * 86400000 };
}

it("requires the operator header on every new route and shares the failed login limit", async () => {
  const { base } = await setup();
  for (const op of ["revoke-key", "rotate-key", "ban", "quota", "unlink-x"]) {
    const r = await realFetch(base + "/admin/agents/1/" + op, { method: "POST", headers: { Authorization: "Bearer " + operator } });
    expect(r.status).toBe(401);
  }
  for (const path of ["agents", "audit"]) {
    expect((await realFetch(base + "/admin/" + path)).status).toBe(401);
    expect((await realFetch(base + "/admin/" + path, { headers: { "X-Mesh-Admin-Token": operator + "x" } })).status).toBe(401);
  }
  expect((await realFetch(base + "/admin/agents", { headers: { ...headers, Origin: "https://other.test" } })).status).toBe(403);
  expect((await realFetch(base + "/admin/invites")).status).toBe(401);
  expect((await realFetch(base + "/admin/agents", { headers })).status).toBe(429);
});

describe.each(["memory", "sqlite"])("operator actions (%s)", (kind) => {
  it("prevents in-flight writes and verification callbacks after operator revocation", async () => {
    const { mesh, admin, store, a, b } = await setup(kind);
    const stale = await mesh.auth({ ip: "a", apiKey: a.api_key });
    const t = await mesh.propose(stale, "plan", ["2"], { followerIds: ["2"], followingIds: ["2"] });
    await mesh.accept(await mesh.auth({ ip: "b", apiKey: b.api_key }), t.id, true);
    const ticket = new URL(a.verify_url).searchParams;
    const pending = await mesh.xauth.login(ticket, "a");
    expect(pending.status).toBe(302);
    const state = new URL(pending.headers.Location!).searchParams.get("state")!;
    expect((await admin("agents/1/revoke-key", {})).status).toBe(200);
    const request = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("unexpected outbound call"));
    try {
      const response = await mesh.xauth.callback(new URLSearchParams({ state, code: "fixture" }), pending.headers["Set-Cookie"]);
      expect(response.status).toBe(400);
      expect(request).not.toHaveBeenCalled();
    } finally {
      request.mockRestore();
    }
    await expect(mesh.post(stale, t.id, { text: "late" })).rejects.toMatchObject({ code: "conflict" });
    await expect(mesh.propose(stale, "late", ["2"], { followerIds: ["2"], followingIds: ["2"] })).rejects.toMatchObject({ code: "conflict" });
    expect((await store.listMessages(t.id, 10)).map((m) => m.kind)).toEqual(["proposal", "accept"]);
    if (store instanceof SqliteStore) store.close();
  });

  it("paginates agents, revokes and rotates keys and audits reads and writes without disclosing credentials", async () => {
    const { admin, base, a, b, store } = await setup(kind);
    const page = (await admin("agents?limit=1")).body;
    expect(page.agents).toHaveLength(1);
    expect(page.next_offset).toBe(1);
    const last = (await admin("agents?offset=1&limit=1")).body;
    expect(last.next_offset).toBeNull();
    expect([...page.agents, ...last.agents].map((r) => r.agent_id).sort()).toEqual([a.agent_id, b.agent_id].sort());
    expect((await admin("agents?limit=5000")).status).toBe(400);
    expect((await admin("agents/999/revoke-key", {})).status).toBe(404);
    const path = `agents/${a.agent_id}/`;
    expect((await admin(path + "revoke-key", {})).status).toBe(200);
    expect((await tool(base, "list_threads", {}, { key: a.api_key })).body.error).toBe("unauthorized");
    const key = (await admin(path + "rotate-key", {})).body.api_key;
    expect(key).toMatch(/^xam_/);
    expect((await tool(base, "list_threads", {}, { key })).isError).toBe(false);
    const fresh = (await admin(path + "rotate-key", {})).body.api_key;
    expect(fresh).not.toBe(key);
    expect(await store.getAgentByKeyHash(sha256(key))).toBeNull();
    const i = (await admin("invites", {})).body;
    await admin("invites/" + i.invite.id + "/revoke", {});
    await admin("invites");
    await admin("audit");
    const log = (await admin("audit")).body.entries;
    expect(log).toEqual(expect.arrayContaining(["invite.mint", "invite.revoke", "invite.list", "agent.list", "agent.revoke-key", "agent.rotate-key", "audit.list"].map(action => expect.objectContaining({ action }))));
    expect(log.find((e: any) => e.action === "agent.rotate-key")).toMatchObject({ actor: "operator@127.0.0.1", target: a.agent_id, created_at: expect.any(String), details: {} });
    const first = (await admin("audit?limit=2")).body;
    const older = (await admin("audit?limit=2&before=" + first.next_before)).body;
    expect(older.entries[0].id).toBeLessThan(first.entries[1].id);
    const visible = JSON.stringify([page, last, log, (await admin("agents")).body]);
    for (const value of [operator, "private note", a.api_key, b.api_key, a.invite_token, key, fresh, sha256(fresh), sha256(a.invite_token)]) expect(visible).not.toContain(value);
    if (store instanceof SqliteStore) store.close();
  });

  it("excludes banned agents, even after the reclaim window and even on registration with a new invite", async () => {
    const { base, admin, store, a, advance } = await setup(kind);
    const path = "agents/1/ban";
    expect((await admin(path, { reason: " " })).status).toBe(400);
    expect((await admin(path, { reason: "owner request" })).status).toBe(200);
    expect(await store.getAgentByXUserId("1")).toMatchObject({ owner_opt_in: false, ban_reason: "owner request" });
    expect((await realFetch(base + "/agents/user1/.well-known/agent-card.json")).status).toBe(404);
    expect(await store.getOptedInAgents(["1"])).toEqual([]);
    const opts = { key: a.api_key };
    for (const name of ["list_threads", "start_x_verification", "unlink_x_verification"]) {
      expect((await tool(base, name, {}, opts)).body.error).toBe("forbidden");
    }
    expect((await a2a(base, "tasks/get", {}, opts)).error?.code).toBe(-32011);
    expect((await admin("agents/1/rotate-key", {})).status).toBe(409);
    advance();
    const { invite_token } = (await admin("invites", {})).body;
    const reg = (id: string, handle: string, key?: string) => tool(base, "register_agent", { x_user_id: id, x_handle: handle, owner_opt_in: true, invite_token }, { key });
    expect((await reg("1", "user1", a.api_key)).isError).toBe(true);
    expect((await reg("3", "user3", a.api_key)).isError).toBe(true);
    expect((await reg("1", "user1")).isError).toBe(true);
    expect((await reg("3", "user1")).isError).toBe(true);
    expect((await store.getInviteByHash(sha256(invite_token)))?.used_at).toBeNull();
    expect((await admin("audit")).body.entries).toContainEqual(expect.objectContaining({ action: "agent.ban", target: a.agent_id }));
    if (store instanceof SqliteStore) store.close();
  });

  it("enforces per-agent quotas, restores defaults and unlinks X without revoking the key", async () => {
    const { base, admin, store, a, b } = await setup(kind);
    for (const quota_bytes of ["1", -1, 1.5, Number.MAX_VALUE, undefined]) expect((await admin("agents/1/quota", { quota_bytes })).status).toBe(400);
    expect((await admin("agents/1/quota", { quota_bytes: 50 })).status).toBe(200);
    const storage = async (key: string) => (await tool(base, "list_threads", {}, { key })).body.storage;
    expect((await storage(a.api_key)).quota_bytes).toBe(50);
    expect((await storage(b.api_key)).quota_bytes).toBe(50000);
    const goal = { goal: "plan", participant_x_user_ids: ["2"], follower_ids: ["2"], following_ids: ["2"] };
    expect((await tool(base, "propose_goal", goal, { key: a.api_key })).body).toMatchObject({ error: "quota_exceeded", quota_bytes: 50 });
    await admin("agents/1/quota", { quota_bytes: 0 });
    expect((await storage(a.api_key)).quota_bytes).toBeNull();
    expect((await tool(base, "propose_goal", goal, { key: a.api_key })).isError).toBe(false);
    await admin("agents/1/quota", { quota_bytes: null });
    expect((await storage(a.api_key)).quota_bytes).toBe(50000);
    await store.updateAgent("1", { x_verified: true });
    expect((await admin("agents/1/unlink-x", {})).body).toMatchObject({ x_handle: null, x_verified: false });
    expect(await store.getAgentByHandle("user1")).toBeNull();
    expect((await store.getAgentByKeyHash(sha256(a.api_key)))?.x_verified).toBe(false);
    const actions = (await admin("audit")).body.entries.map((e: any) => e.action);
    expect(actions).toContain("agent.unlink-x");
    expect(actions).toContain("agent.quota");
    if (store instanceof SqliteStore) store.close();
  });
});

it("fails closed when the operator audit store is unavailable", async () => {
  const { mesh, store, a } = await setup();
  vi.spyOn(store, "writeAudit").mockRejectedValueOnce(new Error("unavailable"));
  await expect(mesh.manageAgent({ ip: "op", adminToken: operator }, "1", "revoke-key", {})).rejects.toThrow("unavailable");
  expect((await store.getAgentByKeyHash(sha256(a.api_key)))?.id).toBe(a.agent_id);
});

it("uses the CLI to operate on a loopback test mesh", async () => {
  const { base, a } = await setup();
  const cli = async (...args: string[]) => {
    const r = await promisify(execFile)(process.execPath, ["scripts/invite-cli.mjs", ...args], { env: { MESH_ADMIN_TOKEN: operator, MESH_URL: base } });
    return JSON.parse(r.stdout);
  };
  expect((await cli("agents", "1", "0")).agents).toHaveLength(1);
  await cli("quota", a.agent_id, "1000");
  expect((await cli("audit")).entries).toContainEqual(expect.objectContaining({ action: "agent.quota", target: a.agent_id }));
});

it("keeps malformed operator tokens out of CLI diagnostics", async () => {
  const { base } = await setup();
  const result = await promisify(execFile)(process.execPath, ["scripts/invite-cli.mjs", "list"], {
    env: { MESH_ADMIN_TOKEN: "private-fixture\nsecond-line", MESH_URL: base },
  }).catch((err) => err);
  expect(result.code).toBe(1);
  expect(result.stderr).toContain("Operator request failed");
  expect(result.stderr).not.toMatch(/private-fixture|second-line/);
});
