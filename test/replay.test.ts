import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterAll, describe, expect, it, vi } from "vitest";
import { handleA2A } from "../src/a2a.js";
import { testConfig } from "../src/config.js";
import { Mesh, type CallContext } from "../src/mesh.js";
import { MemoryStore, SqliteStore, messageBytes } from "../src/store.js";
import { activeThread, call, trio } from "./helpers.js";
import { a2aMessage } from "./http-helpers.js";
import { LegacyDb } from "./legacy-schema.js";

const tmp = mkdtempSync(join(tmpdir(), "mesh-replay-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

async function send(mesh: Mesh, ctx: CallContext, taskId: string, messageId: string, metadata = {}) {
  const params = a2aMessage("original", { taskId, messageId, metadata });
  const r = await handleA2A(mesh, ctx, JSON.stringify({ id: 1, jsonrpc: "2.0", method: "message/send", params }));
  return (r.body as any).result;
}

describe.each(["memory", "sqlite"])("message retries (%s)", (kind) => {
  const make = () => new Mesh(kind === "memory" ? new MemoryStore() : new SqliteStore(":memory:"), testConfig());

  it("rejects ids that cannot round-trip and treats SQL punctuation as ordinary text", async () => {
    const mesh = make();
    const { alice, threadId } = await activeThread(mesh);
    const a = await mesh.auth(alice.ctx);
    for (const messageId of ["id\u0000suffix", "\ud800", "a\u200bb", " spaced "]) {
      await expect(mesh.post(a, threadId, { text: "no", messageId })).rejects.toMatchObject({ code: "invalid" });
    }
    const id = "x' OR 1=1 --";
    const first = await send(mesh, alice.ctx, threadId, id);
    expect(first.history.at(-1).messageId).toBe(id);
    expect(await send(mesh, alice.ctx, threadId, id)).toEqual(first);
    expect(await mesh.store.listMessages(threadId, 10)).toHaveLength(3);
  });

  it("refunds the losing writer's budget when a different mesh wins just before insert", async () => {
    // Both meshes share the persisted write-rate bucket in the store: 1050 bytes allows two
    // overlapping writes (518 + 517 = 1035), so the third ("next", 516) succeeds only if the
    // losing writer refunded its reservation.
    const mesh = make();
    const { alice, threadId } = await activeThread(mesh);
    const tight = { capacity: 1050, refillPerSec: 0.0001 };
    const winner = new Mesh(mesh.store, testConfig({ writeRate: tight }));
    const other = new Mesh(mesh.store, testConfig({ writeRate: tight }));
    const a = await mesh.auth(alice.ctx);
    const original = mesh.store.insertMessage.bind(mesh.store);
    vi.spyOn(mesh.store, "insertMessage").mockImplementationOnce(async (m, opts) => {
      await winner.post(a, threadId, { text: "first", messageId: "race", needsHuman: true });
      return original(m, opts);
    });
    const replay = await other.post(a, threadId, { text: "second", messageId: "race", setStatus: "completed" });
    expect(replay.thread.status).toBe("input_required");
    expect(replay.message.message.parts).toEqual([{ kind: "text", text: "first" }]);
    await other.post(a, threadId, { text: "next" });
    expect(await mesh.store.listMessages(threadId, 10)).toHaveLength(4);
  });

  it("rolls back cancellation and the entire proposal when a competing write consumes quota", async () => {
    const mesh = make();
    const { alice, threadId } = await activeThread(mesh);
    const stale = await mesh.auth(alice.ctx);
    await mesh.post(stale, threadId, { text: "x".repeat(700) });
    const used = (await mesh.auth(alice.ctx)).stored_bytes;
    mesh.cfg.agentQuotaBytes = used + 350;
    await expect(mesh.propose(stale, "another", ["2"])).rejects.toMatchObject({ code: "quota_exceeded" });
    expect(await mesh.threads(stale)).toHaveLength(1);
    expect((await mesh.auth(alice.ctx)).stored_bytes).toBe(used);
    mesh.cfg.agentQuotaBytes = 0;
    for (let i = 0; i < 18; i++) await mesh.post(stale, threadId, { text: "x".repeat(4000) });
    mesh.cfg.agentQuotaBytes = 1;
    await expect(mesh.cancel(stale, threadId)).rejects.toMatchObject({ code: "quota_exceeded" });
    expect((await mesh.thread(stale, threadId)).status).toBe("active");
  });

  it("replays the original result after later posts and completion, even at quota", async () => {
    const mesh = make();
    const { alice, bob, threadId } = await activeThread(mesh);
    const first = await send(mesh, alice.ctx, threadId, "same", { needs_human: true });
    expect(first.status.state).toBe("input-required");
    await mesh.post(await mesh.auth(bob.ctx), threadId, { text: "done", setStatus: "completed" });
    const before = await mesh.auth(alice.ctx);
    mesh.cfg.agentQuotaBytes = before.stored_bytes;
    expect(await send(mesh, alice.ctx, threadId, "same")).toEqual(first);
    expect((await mesh.auth(alice.ctx)).stored_bytes).toBe(before.stored_bytes);
    expect((await mesh.store.getThread(threadId))?.status).toBe("completed");
  });

  it("rolls back a state-changing send if the store refuses it at commit", async () => {
    const mesh = make();
    const { alice, bob, threadId } = await activeThread(mesh);
    const stale = await mesh.auth(alice.ctx);
    await mesh.post(stale, threadId, { text: "x".repeat(1000) });
    mesh.cfg.agentQuotaBytes = stale.stored_bytes + 900;
    const before = await mesh.thread(await mesh.auth(bob.ctx), threadId);
    await expect(mesh.post(stale, threadId, { text: "?", needsHuman: true, messageId: "no" })).rejects.toMatchObject({ code: "quota_exceeded" });
    expect(await mesh.store.getThread(threadId)).toEqual(before);
    expect(await mesh.store.getMessageById(threadId, "1", "no")).toBeNull();
  });

  it("coalesces concurrent sends and scopes the id to both thread and sender", async () => {
    const mesh = make();
    const { alice, bob, threadId } = await activeThread(mesh);
    const a = await mesh.auth(alice.ctx);
    const deliveries = await Promise.all(Array.from({ length: 8 }, () => mesh.post(a, threadId, { text: "once", messageId: "reused" })));
    expect(new Set(deliveries.map((d) => d.message.id)).size).toBe(1);
    expect((await mesh.auth(alice.ctx)).stored_bytes - a.stored_bytes).toBe(messageBytes(deliveries[0]!.message.message));
    const other = await mesh.post(await mesh.auth(bob.ctx), threadId, { text: "also once", messageId: "reused" });
    expect(other.message.id).not.toBe(deliveries[0]!.message.id);
    const next = await mesh.propose(await mesh.auth(alice.ctx), "another", ["2"]);
    await mesh.accept(await mesh.auth(bob.ctx), next.id, true);
    const second = await mesh.post(await mesh.auth(alice.ctx), next.id, { text: "different", messageId: "reused" });
    expect(second.message.thread_id).toBe(next.id);
    expect(second.message.id).not.toBe(deliveries[0]!.message.id);
    const duplicate = await mesh.store.insertMessage(other.message, { limitBytes: 0 });
    expect(duplicate.id).toBe(other.message.id);
  });

  it("replays A2A accepts and declines without reopening access or changing decisions", async () => {
    const mesh = make();
    const { alice, bob, carol } = await trio(mesh);
    const t = await mesh.propose(await mesh.auth(alice.ctx), "plan", ["2", "3"]);
    const yes = await send(mesh, bob.ctx, t.id, "rsvp", { accept: true });
    const no = await send(mesh, carol.ctx, t.id, "rsvp", { accept: false });
    expect(no.metadata.mesh_status).toBe("active");
    expect(await send(mesh, bob.ctx, t.id, "rsvp", { accept: false })).toEqual(yes);
    expect(await send(mesh, carol.ctx, t.id, "rsvp", { accept: true })).toEqual(no);
    expect(no.history).toEqual([]);
    expect((await mesh.store.listMessages(t.id, 10)).map((m) => m.kind)).toEqual(["proposal", "accept", "decline"]);
    expect((await call(mesh, carol.ctx, "read_thread", { thread_id: t.id })).body.error).toBe("not_found");
  });

  it("lets MCP callers safely retry a completing post with message_id", async () => {
    const mesh = make();
    const { alice, threadId } = await activeThread(mesh);
    const post = (text: string) => call(mesh, alice.ctx, "post_update", { thread_id: threadId, message_id: "mcp-1", text, set_status: "completed" });
    const first = await post("done");
    expect(first.isError).toBe(false);
    expect(await post("different")).toEqual(first);
  });
});

it("survives a SQLite reopen and a concurrent duplicate from another mesh process", async () => {
  const file = join(tmp, "reopen.db");
  const a = new SqliteStore(file);
  const mesh = new Mesh(a, testConfig());
  const { alice, bob, threadId } = await activeThread(mesh);
  const b = new SqliteStore(file);
  const other = new Mesh(b, testConfig());
  const [first, second] = await Promise.all([send(mesh, alice.ctx, threadId, "id"), send(other, alice.ctx, threadId, "id")]);
  expect(first).toEqual(second);
  expect((await a.listMessages(threadId, 10)).length).toBe(3);
  await mesh.post(await mesh.auth(bob.ctx), threadId, { text: "later", setStatus: "completed" });
  a.close();
  b.close();
  const reopened = new SqliteStore(file);
  expect(await send(new Mesh(reopened, testConfig()), alice.ctx, threadId, "id")).toEqual(first);
  reopened.close();
});

it("preserves historical duplicates, replays the first and enforces uniqueness on new SQLite inserts", async () => {
  const file = join(tmp, "legacy.db");
  const old = new LegacyDb(file);
  old.agent("1", "alice");
  const id = old.thread("1", ["1"], "old", "active");
  const sql = "insert into mesh_messages(id, thread_id, from_x_user_id, message, created_at) values (?, ?, '1', ?, ?)";
  const args = [id, JSON.stringify({ messageId: "old" }), "2026-01-01"] as const;
  for (const key of ["first", "second"]) old.db.prepare(sql).run(key, ...args);
  old.close();
  const store = new SqliteStore(file);
  expect((await store.listMessages(id, 10))).toHaveLength(2);
  expect((await store.getMessageById(id, "1", "old"))?.id).toBe("first");
  const raw = new DatabaseSync(file);
  expect(() => raw.prepare(sql).run("third", ...args)).toThrow(/unique/i);
  raw.close();
  store.close();
});

it("preserves the proposal's message ID and replays its original state within that thread", async () => {
  const mesh = new Mesh(new MemoryStore(), testConfig());
  const { alice, bob } = await trio(mesh);
  const params = a2aMessage("goal", { messageId: "first", metadata: { to_x_user_id: "2" } });
  const res = await handleA2A(mesh, alice.ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "message/send", params }));
  const original = (res.body as any).result;
  expect(original.history[0].messageId).toBe("first");
  await mesh.accept(await mesh.auth(bob.ctx), original.id, true);
  expect(await send(mesh, alice.ctx, original.id, "first")).toEqual(original);
  expect((await mesh.store.getThread(original.id))?.status).toBe("active");
});
