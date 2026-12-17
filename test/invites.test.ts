import type { AddressInfo } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createHttpServer } from "../src/http.js";
import { sha256, UNVERIFIED_HOLD_MS } from "../src/mesh.js";
import { MemoryStore, SqliteStore } from "../src/store.js";
import { Mesh } from "../src/mesh.js";
import { testConfig } from "../src/config.js";
import { call, newMesh } from "./helpers.js";

const OP = "operator-secret-token";
const DAY = 86_400_000;

function clock(start = Date.now()) {
  let t = start;
  return { now: () => t, advance: (ms: number) => (t += ms) };
}

const reg = (id: string, handle: string, extra: Record<string, unknown> = {}) => ({ x_user_id: id, x_handle: handle, owner_opt_in: true, ...extra });

async function mint(mesh: Mesh, body: Record<string, unknown> = {}) {
  return mesh.mintInvite({ ip: "op", adminToken: OP }, body);
}

describe("single-use invites", () => {
  it.each(["memory", "sqlite"])("a lost response cannot reopen a committed invite (%s)", async (kind) => {
    const store = kind === "sqlite" ? new SqliteStore(":memory:") : new MemoryStore();
    const mesh = new Mesh(store, testConfig({ adminToken: OP }));
    const inviteToken = (await mint(mesh)).invite_token;
    const insert = store.insertAgent.bind(store);
    vi.spyOn(store, "insertAgent").mockImplementationOnce(async (...args) => {
      await insert(...args);
      throw new Error("response lost after commit");
    });
    await expect(mesh.register({ ip: "a" }, reg("1", "a"), { inviteToken })).rejects.toThrow("response lost");
    expect(await store.getAgentByXUserId("1")).toBeTruthy();
    await expect(mesh.register({ ip: "b" }, reg("2", "b"), { inviteToken })).rejects.toThrow(/already used/);
    if (store instanceof SqliteStore) store.close();
  });

  it.each(["memory", "sqlite"])("a racing rotation cannot retire another agent or consume an invite (%s)", async (kind) => {
    const c = clock();
    const store = kind === "sqlite" ? new SqliteStore(":memory:") : new MemoryStore();
    const mesh = new Mesh(store, testConfig({ adminToken: OP }), c.now);
    const enroll = async (id: string) => mesh.register({ ip: id }, reg(id, "u" + id), { inviteToken: (await mint(mesh)).invite_token });
    const holder = await enroll("1");
    const target = await enroll("2");
    c.advance(2 * DAY);
    const inviteToken = (await mint(mesh)).invite_token;
    const get = store.getAgentByHandle.bind(store);
    vi.spyOn(store, "getAgentByHandle").mockImplementationOnce(async (handle) => {
      const other = new Mesh(store, mesh.cfg, c.now);
      await other.register({ ip: "2", apiKey: target.apiKey }, reg("2", "u2"));
      return get(handle);
    });
    await expect(mesh.register({ ip: "3" }, reg("2", "u1"), { inviteToken })).rejects.toMatchObject({ code: "forbidden" });
    expect(await store.getAgentByHandle("u1")).toEqual(holder.agent);
    expect((await store.getInviteByHash(sha256(inviteToken)))?.used_at).toBeNull();
    if (store instanceof SqliteStore) store.close();
  });

  it.each(["memory", "sqlite"])("only one of two independent meshes can claim an invite (%s)", async (kind) => {
    const store = kind === "sqlite" ? new SqliteStore(":memory:") : new MemoryStore();
    const cfg = testConfig({ adminToken: OP });
    const mesh = new Mesh(store, cfg);
    const inviteToken = (await mint(mesh)).invite_token;
    const results = await Promise.allSettled([mesh, new Mesh(store, cfg)].map((m, i) =>
      m.register({ ip: "ip" + i }, reg(String(i), "a" + i), { inviteToken })));
    expect(results.filter(r => r.status === "fulfilled")).toHaveLength(1);
    expect(await store.listAgents(5, 0)).toHaveLength(1);
    if (store instanceof SqliteStore) store.close();
  });

  it("operator mints a 32+ byte token, stored only as a hash, default expiry 7 days", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    const m = await mint(mesh, { note: "for Donnie", x_handle: "@Darkoh" });
    expect(m.invite_token.startsWith("xmi_")).toBe(true);
    expect(Buffer.from(m.invite_token.slice(4), "base64url").length).toBeGreaterThanOrEqual(32);
    expect(m.invite).toMatchObject({ status: "unused", note: "for Donnie", x_handle: "darkoh", x_user_id: null });
    expect(Date.parse(m.invite.expires_at) - c.now()).toBe(7 * DAY);
    const stored = await mesh.store.getInviteByHash(sha256(m.invite_token));
    expect(stored?.token_hash).toBe(sha256(m.invite_token));
    expect(JSON.stringify(await mesh.store.listInvites())).not.toContain(m.invite_token);
    const list = await mesh.listInvites({ ip: "op", adminToken: OP });
    expect(JSON.stringify(list)).not.toContain(m.invite_token);
    expect(JSON.stringify(list)).not.toContain(sha256(m.invite_token));
  });

  it("mint, list and revoke need the operator token", async () => {
    const mesh = newMesh({ adminToken: OP });
    await expect(mesh.mintInvite({ ip: "x" }, {})).rejects.toMatchObject({ code: "unauthorized" });
    await expect(mesh.mintInvite({ ip: "x", adminToken: "wrong" }, {})).rejects.toMatchObject({ code: "unauthorized" });
    await expect(mesh.listInvites({ ip: "x", adminToken: "wrong" })).rejects.toMatchObject({ code: "unauthorized" });
    await expect(mesh.revokeInvite({ ip: "x" }, "id")).rejects.toMatchObject({ code: "unauthorized" });
    const open = newMesh();
    await expect(open.mintInvite({ ip: "x", adminToken: "" }, {})).rejects.toMatchObject({ code: "forbidden" });
    await expect(mesh.mintInvite({ ip: "x", adminToken: OP }, { expires_in_days: 0 })).rejects.toMatchObject({ code: "invalid" });
    await expect(mesh.mintInvite({ ip: "x", adminToken: OP }, { expires_in_days: 91 })).rejects.toMatchObject({ code: "invalid" });
    await expect(mesh.mintInvite({ ip: "x", adminToken: OP }, { x_user_id: "abc" })).rejects.toMatchObject({ code: "invalid" });
  });

  it("register_agent with invite_token succeeds once; reuse is rejected", async () => {
    const mesh = newMesh({ adminToken: OP });
    const m = await mint(mesh);
    const first = await call(mesh, { ip: "a" }, "register_agent", reg("1", "alice", { invite_token: m.invite_token }));
    expect(first.isError).toBe(false);
    const again = await call(mesh, { ip: "b" }, "register_agent", reg("2", "bob", { invite_token: m.invite_token }));
    expect(again.isError).toBe(true);
    expect(again.body.message).toContain("already used");
    expect(await mesh.store.getAgentByXUserId("2")).toBeNull();
    const list = await mesh.listInvites({ ip: "op", adminToken: OP });
    expect(list.invites[0]).toMatchObject({ status: "used", used_by_x_user_id: "1" });
  });

  it("requires invite_token even when a valid invite is provided in an operator field", async () => {
    const mesh = newMesh({ adminToken: OP });
    const m = await mint(mesh);
    expect((await call(mesh, { ip: "a" }, "register_agent", reg("1", "alice", { admin_token: m.invite_token }))).body.error).toBe("forbidden");
    expect((await call(mesh, { ip: "a", adminToken: m.invite_token }, "register_agent", reg("2", "bob"))).body.error).toBe("forbidden");
    expect((await call(mesh, { ip: "a", adminToken: OP }, "register_agent", reg("3", "carol", { invite_token: m.invite_token }))).isError).toBe(false);
    const none = await call(mesh, { ip: "a" }, "register_agent", reg("4", "dave"));
    expect(none.isError).toBe(true);
    expect(none.body.message).toContain("invite-only");
  });

  it.each(["memory", "sqlite"])("rotation restarts the hold without inspecting or consuming an invite (%s)", async (kind) => {
    const c = clock();
    const store = kind === "sqlite" ? new SqliteStore(":memory:") : new MemoryStore();
    const mesh = new Mesh(store, testConfig({ adminToken: OP }), c.now);
    const input = reg("42", "alice");
    const a = await mesh.register({ ip: "a" }, input, { inviteToken: (await mint(mesh)).invite_token });
    c.advance(2 * DAY);
    const spare = await mint(mesh);
    const b = await mesh.register({ ip: "a", apiKey: a.apiKey }, input, { inviteToken: spare.invite_token });
    expect((await store.getInviteByHash(sha256(spare.invite_token)))?.used_at).toBeNull();
    expect(Date.parse(b.agent.created_at)).toBe(c.now());
    c.advance(DAY - 1);
    const reclaim = () => mesh.register({ ip: "b" }, input, { inviteToken: spare.invite_token });
    await expect(reclaim()).rejects.toMatchObject({ code: "forbidden" });
    c.advance(1);
    expect((await reclaim()).reclaimed).toBe(true);
    if (store instanceof SqliteStore) store.close();
  });

  it("ignores an unrelated invite on rotation and preserves a verified registration date", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    const input = reg("42", "alice");
    const a = await mesh.register({ ip: "a" }, input, { inviteToken: (await mint(mesh)).invite_token });
    await mesh.store.updateAgent("42", { x_verified: true });
    c.advance(3 * DAY);
    const other = await mint(mesh, { x_user_id: "2" });
    const b = await mesh.register({ ip: "a", apiKey: a.apiKey }, input, { inviteToken: other.invite_token });
    expect(b.rotated).toBe(true);
    expect(b.agent.created_at).toBe(a.agent.created_at);
  });

  it("concurrent registrations with one invite: exactly one succeeds", async () => {
    const mesh = newMesh({ adminToken: OP });
    const m = await mint(mesh);
    const rs = await Promise.all([1, 2, 3, 4, 5].map((i) => call(mesh, { ip: "ip" + i }, "register_agent", reg(String(i), "u" + i, { invite_token: m.invite_token }))));
    expect(rs.filter((r) => !r.isError)).toHaveLength(1);
  });

  it("expired and revoked invites are rejected", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    const m = await mint(mesh, { expires_in_days: 1 });
    c.advance(DAY + 1000);
    const exp = await call(mesh, { ip: "a" }, "register_agent", reg("1", "alice", { invite_token: m.invite_token }));
    expect(exp.body.message).toContain("expired");
    const r = await mint(mesh);
    const rev = await mesh.revokeInvite({ ip: "op", adminToken: OP }, r.invite.id);
    expect(rev.invite.status).toBe("revoked");
    const rr = await call(mesh, { ip: "a" }, "register_agent", reg("1", "alice", { invite_token: r.invite_token }));
    expect(rr.body.message).toContain("revoked");
    await expect(mesh.revokeInvite({ ip: "op", adminToken: OP }, r.invite.id)).rejects.toMatchObject({ code: "conflict" });
    await expect(mesh.revokeInvite({ ip: "op", adminToken: OP }, "nope")).rejects.toMatchObject({ code: "not_found" });
    const list = await mesh.listInvites({ ip: "op", adminToken: OP });
    expect(list.invites.map((i) => i.status).sort()).toEqual(["expired", "revoked"]);
  });

  it("bindings to x_user_id and x_handle are enforced; a mismatched attempt does not use up the invite", async () => {
    const mesh = newMesh({ adminToken: OP });
    const m = await mint(mesh, { x_user_id: "42", x_handle: "darkoh" });
    const wrongId = await call(mesh, { ip: "a" }, "register_agent", reg("43", "darkoh", { invite_token: m.invite_token }));
    expect(wrongId.body.message).toContain("different X user id");
    const wrongHandle = await call(mesh, { ip: "a" }, "register_agent", reg("42", "other", { invite_token: m.invite_token }));
    expect(wrongHandle.body.message).toContain("different X handle");
    const ok = await call(mesh, { ip: "a" }, "register_agent", reg("42", "Darkoh", { invite_token: m.invite_token }));
    expect(ok.isError).toBe(false);
  });

  it("a failed registration does not consume the invite", async () => {
    const mesh = newMesh({ adminToken: OP });
    await call(mesh, { ip: "a" }, "register_agent", reg("1", "alice", { invite_token: (await mint(mesh)).invite_token }));
    const m = await mint(mesh);
    const clash = await call(mesh, { ip: "b" }, "register_agent", reg("2", "alice", { invite_token: m.invite_token }));
    expect(clash.body.error).toBe("conflict");
    const ok = await call(mesh, { ip: "b" }, "register_agent", reg("2", "bob", { invite_token: m.invite_token }));
    expect(ok.isError).toBe(false);
  });

  it("unknown invite tokens are refused", async () => {
    const mesh = newMesh({ adminToken: OP });
    const r = await call(mesh, { ip: "a" }, "register_agent", reg("1", "alice", { invite_token: "xmi_nope" }));
    expect(r.body).toEqual({ error: "forbidden", message: "Invalid registration invite token." });
  });
});

describe("admin HTTP routes", () => {
  const servers: { close: () => void }[] = [];
  afterEach(() => servers.splice(0).forEach((s) => s.close()));
  async function serve(mesh: Mesh) {
    const server = createHttpServer(mesh);
    servers.push(server);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    return "http://127.0.0.1:" + (server.address() as AddressInfo).port;
  }

  it("mint, list, revoke over HTTP with the operator token; refuses without it", async () => {
    const mesh = newMesh({ adminToken: OP });
    const base = await serve(mesh);
    const noAuth = await fetch(base + "/admin/invites", { method: "POST" });
    expect(noAuth.status).toBe(401);
    const wrong = await fetch(base + "/admin/invites", { headers: { "X-Mesh-Admin-Token": "nope" } });
    expect(wrong.status).toBe(401);
    const minted = await fetch(base + "/admin/invites", { method: "POST", headers: { "X-Mesh-Admin-Token": OP, "Content-Type": "application/json" }, body: JSON.stringify({ note: "donnie", x_user_id: "77" }) });
    expect(minted.status).toBe(201);
    const m = (await minted.json()) as { invite_token: string; invite: { id: string } };
    expect(m.invite_token).toMatch(/^xmi_/);
    for (const [method, path] of [["GET", ""], ["POST", ""], ["POST", "/" + m.invite.id + "/revoke"]] as const) {
      const bearer = await fetch(base + "/admin/invites" + path, { method, headers: { Authorization: "Bearer " + OP } });
      expect(bearer.status).toBe(401);
    }
    const listed = await fetch(base + "/admin/invites", { headers: { "X-Mesh-Admin-Token": OP } });
    expect(listed.status).toBe(200);
    const list = (await listed.json()) as { invites: { id: string; note: string }[] };
    expect(list.invites).toHaveLength(1);
    expect(list.invites[0]).toMatchObject({ id: m.invite.id, note: "donnie" });
    expect(JSON.stringify(list)).not.toContain(m.invite_token);
    const bad = await fetch(base + "/admin/invites", { method: "POST", headers: { "X-Mesh-Admin-Token": OP }, body: "{not json" });
    expect(bad.status).toBe(400);
    const rev = await fetch(base + "/admin/invites/" + m.invite.id + "/revoke", { method: "POST", headers: { "X-Mesh-Admin-Token": OP } });
    expect(rev.status).toBe(200);
    const reg = await call(mesh, { ip: "a" }, "register_agent", { x_user_id: "77", x_handle: "darkoh", owner_opt_in: true, invite_token: m.invite_token });
    expect(reg.body.message).toContain("revoked");
  });
});

describe("unverified registrations do not block the real owner forever", () => {
  it("after 24 hours an unverified registration of the same x_user_id can be replaced; the old key stops working", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    const squatter = await call(mesh, { ip: "s" }, "register_agent", reg("42", "fake", { invite_token: (await mint(mesh)).invite_token }));
    const oldKey = squatter.body.api_key as string;
    const oldId = squatter.body.agent_id as string;
    const early = await call(mesh, { ip: "o" }, "register_agent", reg("42", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    expect(early.isError).toBe(true);
    c.advance(UNVERIFIED_HOLD_MS + 1000);
    const m = await mint(mesh);
    const owner = await call(mesh, { ip: "o" }, "register_agent", reg("42", "darkoh", { invite_token: m.invite_token }));
    expect(owner.isError).toBe(false);
    expect(owner.body.reclaimed).toBe(true);
    expect(owner.body.agent_id).not.toBe(oldId);
    expect(await mesh.store.getAgentByKeyHash(sha256(oldKey))).toBeNull();
    expect(await mesh.store.getAgentByHandle("fake")).toBeNull();
    expect((await mesh.store.getAgentByXUserId("42"))?.x_handle).toBe("darkoh");
  });

  it("a verified registration is never replaced", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    await call(mesh, { ip: "s" }, "register_agent", reg("42", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    await mesh.store.updateAgent("42", { x_verified: true });
    c.advance(30 * DAY);
    const r = await call(mesh, { ip: "o" }, "register_agent", reg("42", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    expect(r.isError).toBe(true);
  });

  it("a handle held by a stale unverified agent of another x_user_id is freed for a new registration", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    const squatter = await call(mesh, { ip: "s" }, "register_agent", reg("999", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    const early = await call(mesh, { ip: "o" }, "register_agent", reg("42", "Darkoh", { invite_token: (await mint(mesh)).invite_token }));
    expect(early.body.error).toBe("conflict");
    c.advance(UNVERIFIED_HOLD_MS + 1000);
    const owner = await call(mesh, { ip: "o" }, "register_agent", reg("42", "Darkoh", { invite_token: (await mint(mesh)).invite_token }));
    expect(owner.isError).toBe(false);
    expect((await mesh.store.getAgentByHandle("darkoh"))?.x_user_id).toBe("42");
    expect(await mesh.store.getAgentByKeyHash(sha256(squatter.body.api_key))).toBeNull();
    const ctx = { ip: "op", adminToken: OP };
    await expect(mesh.manageAgent(ctx, "999", "unlink-x", {})).rejects.toMatchObject({ code: "conflict" });
    await expect(mesh.manageAgent(ctx, "999", "rotate-key", {})).rejects.toMatchObject({ code: "conflict" });
  });

  it("a handle held by a verified agent of another x_user_id stays taken", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    await call(mesh, { ip: "s" }, "register_agent", reg("999", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    await mesh.store.updateAgent("999", { x_verified: true });
    c.advance(30 * DAY);
    const r = await call(mesh, { ip: "o" }, "register_agent", reg("42", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    expect(r.body.error).toBe("conflict");
  });

  it("the key holder can still rotate an old unverified registration", async () => {
    const c = clock();
    const mesh = newMesh({ adminToken: OP }, c.now);
    const a = await call(mesh, { ip: "s" }, "register_agent", reg("42", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    c.advance(3 * DAY);
    const r = await call(mesh, { ip: "s", apiKey: a.body.api_key }, "register_agent", reg("42", "darkoh", { invite_token: (await mint(mesh)).invite_token }));
    expect(r.isError).toBe(false);
    expect(r.body.rotated).toBe(true);
    expect(r.body.agent_id).toBe(a.body.agent_id);
  });
});

describe("invite storage on SQLite", () => {
  it("persists invites across reopen, claims atomically, and reclaims unverified rows", async () => {
    const path = join(mkdtempSync(join(tmpdir(), "mesh-invites-")), "mesh.db");
    let store = new SqliteStore(path);
    const mesh = new Mesh(store, testConfig({ adminToken: OP }));
    const m = await mint(mesh, { note: "n" });
    store = new SqliteStore(path);
    const mesh2 = new Mesh(store, testConfig({ adminToken: OP }));
    expect((await mesh2.store.listInvites())[0]?.note).toBe("n");
    const rs = await Promise.all([1, 2, 3].map((i) => call(mesh2, { ip: "i" + i }, "register_agent", reg(String(i), "u" + i, { invite_token: m.invite_token }))));
    expect(rs.filter((r) => !r.isError)).toHaveLength(1);
    const inv = (await store.listInvites())[0]!;
    expect(inv.used_at).not.toBeNull();
    expect(await store.releaseInvite(inv.id, "someone-else")).toBeUndefined();
    expect((await store.listInvites())[0]!.used_at).not.toBeNull();

    const before = (await store.getAgentByXUserId("1")) ?? (await store.getAgentByXUserId("2")) ?? (await store.getAgentByXUserId("3"));
    const re = await store.reclaimAgent(before!.x_user_id, { x_user_id: before!.x_user_id, x_handle: "new", agent_card_url: null, display_name: null, owner_opt_in: true, opted_in_at: null, api_key_hash: "h" });
    expect(re?.id).not.toBe(before!.id);
    expect(await store.retireUnverifiedAgent(before!.x_user_id)).toBe(true);
    expect(await store.getAgentByHandle("new")).toBeNull();
    await store.updateAgent(before!.x_user_id, { x_verified: true });
    expect(await store.retireUnverifiedAgent(before!.x_user_id)).toBe(false);
    expect(await store.reclaimAgent(before!.x_user_id, { x_user_id: before!.x_user_id, x_handle: "x", agent_card_url: null, display_name: null, owner_opt_in: true, opted_in_at: null, api_key_hash: "h" })).toBeNull();
  });

  it("memory store claims once", async () => {
    const s = new MemoryStore();
    const i = await s.insertInvite({ token_hash: "h", x_user_id: null, x_handle: null, note: null, expires_at: "2999-01-01T00:00:00.000Z" });
    const now = new Date().toISOString();
    const claims = await Promise.all([s.claimInvite(i.id, "1", now), s.claimInvite(i.id, "2", now)]);
    expect(claims.filter(Boolean)).toHaveLength(1);
  });
});
