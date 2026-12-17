import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { createStore, MemoryStore, SupabaseStore } from "../src/store.js";

/** A stand-in for supabase-js's query builder: records every call, resolves to the next queued result. */
function mockClient(results: { data: unknown; error: { message: string } | null }[]) {
  const queries: { table: string; calls: [string, ...unknown[]][] }[] = [];
  const client = {
    from(table: string) {
      const q = { table, calls: [] as [string, ...unknown[]][] };
      queries.push(q);
      const builder: any = new Proxy({}, {
        get(_t, prop: string) {
          if (prop === "then") {
            const r = results.shift() ?? { data: null, error: null };
            return (ok: (v: unknown) => unknown, bad: (e: unknown) => unknown) => Promise.resolve(r).then(ok, bad);
          }
          return (...args: unknown[]) => {
            q.calls.push([prop, ...args]);
            return builder;
          };
        },
      });
      return builder;
    },
  };
  return { db: client as unknown as SupabaseClient, queries };
}
const ok = (data: unknown) => ({ data, error: null });

describe("SupabaseStore (mocked client)", () => {
  it("looks agents up by key hash and by handle (escaping LIKE wildcards)", async () => {
    const { db, queries } = mockClient([ok({ id: "a", x_user_id: "1" }), ok([{ x_handle: "jackXd" }, { x_handle: "Jack_D" }])]);
    const store = new SupabaseStore(db);
    expect(await store.getAgentByKeyHash("abc")).toMatchObject({ x_user_id: "1" });
    expect(queries[0]).toEqual({ table: "mesh_agents", calls: [["select", "*"], ["eq", "api_key_hash", "abc"], ["maybeSingle"]] });
    const found = await store.getAgentByHandle("jack_d");
    expect(queries[1]!.calls[1]).toEqual(["ilike", "x_handle", "jack\\_d"]);
    expect(found?.x_handle).toBe("Jack_D"); // the wildcard match "jackXd" is not returned
  });

  it("asks only for opted-in agents, in chunks", async () => {
    const { db, queries } = mockClient([ok([{ x_user_id: "0" }]), ok([{ x_user_id: "200" }]), ok(null)]);
    const store = new SupabaseStore(db);
    const ids = Array.from({ length: 450 }, (_, i) => String(i));
    const agents = await store.getOptedInAgents([...ids, "0"]);
    expect(agents.map((a) => a.x_user_id)).toEqual(["0", "200"]);
    expect(queries).toHaveLength(3);
    expect((queries[0]!.calls[1]![2] as string[]).length).toBe(200);
    expect((queries[2]!.calls[1]![2] as string[]).length).toBe(50);
    for (const q of queries) expect(q.calls[2]).toEqual(["eq", "owner_opt_in", true]);
  });

  it("guards agent writes by version and sends the new hold start on rotation", async () => {
    const { db, queries } = mockClient([ok(null)]);
    const store = new SupabaseStore(db);
    const before = "2026-12-17T10:00:00.000Z";
    const after = "2026-12-18T10:00:00.000Z";
    await expect(store.updateAgent("1", { created_at: after }, before)).rejects.toMatchObject({ code: "stale_agent" });
    expect(queries[0]!.calls).toContainEqual(["eq", "updated_at", before]);
    expect(queries[0]!.calls[0]![1]).toMatchObject({ created_at: after });
  });

  it("updates threads with compare-and-set on updated_at", async () => {
    const { db, queries } = mockClient([ok({ id: "t", status: "active" }), ok(null)]);
    const store = new SupabaseStore(db);
    expect(await store.updateThread("t", { status: "active" }, "2026-11-16T00:00:00+00:00")).toMatchObject({ status: "active" });
    const calls = queries[0]!.calls;
    expect(queries[0]!.table).toBe("mesh_threads");
    expect(calls[0]![0]).toBe("update");
    expect(calls[0]![1]).toMatchObject({ status: "active", updated_at: expect.any(String) });
    expect(calls.slice(1, 3)).toEqual([["eq", "id", "t"], ["eq", "updated_at", "2026-11-16T00:00:00+00:00"]]);
    expect(await store.updateThread("t", { status: "active" }, "stale")).toBeNull(); // lost the race
  });

  it("lists a participant's threads and a thread's latest messages oldest-first", async () => {
    const { db, queries } = mockClient([ok([]), ok([{ id: "m2" }, { id: "m1" }])]);
    const store = new SupabaseStore(db);
    await store.listThreadsFor("1", "active");
    expect(queries[0]!.calls).toEqual([["select", "*"], ["contains", "participants", ["1"]], ["not", "declined_by", "cs", "{1}"], ["not", "left_by", "cs", "{1}"], ["eq", "status", "active"], ["order", "updated_at", { ascending: false }], ["limit", 100]]);
    const msgs = await store.listMessages("t", 2);
    expect(msgs.map((m) => m.id)).toEqual(["m1", "m2"]);
    expect(queries[1]!.calls).toContainEqual(["limit", 2]);
  });

  it("inserts rows and hides database error text from callers", async () => {
    const { db, queries } = mockClient([ok({ id: "m" }), { data: null, error: { message: "relation secret_table does not exist" } }]);
    const store = new SupabaseStore(db);
    const m = { thread_id: "t", from_x_user_id: "1", kind: "update" as const, message: { kind: "message" }, needs_human: false };
    expect(await store.insertMessage(m)).toEqual({ id: "m" });
    expect(queries[0]).toEqual({ table: "mesh_messages", calls: [["insert", m], ["select", "*"], ["single"]] });
    await expect(store.getThread("t")).rejects.toThrow(/^The mesh database is unavailable/);
  });
});

describe("createStore", () => {
  it("picks Supabase when both variables are set, memory on MESH_STORE=memory", () => {
    expect(createStore({ MESH_STORE: "memory" })).toBeInstanceOf(MemoryStore);
    expect(createStore({ SUPABASE_URL: "https://example.supabase.co", MESH_STORE: "memory" })).toBeInstanceOf(MemoryStore);
    expect(createStore({ SUPABASE_URL: "https://example.supabase.co", SUPABASE_SERVICE_ROLE_KEY: "k" })).toBeInstanceOf(SupabaseStore);
    expect(createStore({ SUPABASE_URL: "https://example.supabase.co", SUPABASE_SERVICE_ROLE_KEY: "k", MESH_STORE: "memory" })).toBeInstanceOf(SupabaseStore);
  });
});

it("uses bounded agent and audit queries, and protects banned rows during reclaim", async () => {
  const { db, queries } = mockClient([ok([]), ok({ id: "a" }), ok(null), ok([]), ok(null)]);
  const s = new SupabaseStore(db);
  await s.listAgents(5, 10);
  expect(queries[0]!.calls).toContainEqual(["range", 10, 14]);
  expect((await s.getAgentById("a"))?.id).toBe("a");
  const entry = { actor: "operator", action: "agent.list", target: "agents", details: {} };
  await s.writeAudit(entry);
  expect(queries[2]).toEqual({ table: "mesh_admin_audit", calls: [["insert", entry]] });
  await s.listAudit(2, 5);
  expect(queries[3]!.calls).toContainEqual(["lt", "id", 5]);
  await s.reclaimAgent("1", { x_user_id: "1", x_handle: "new", agent_card_url: null, display_name: null, owner_opt_in: true, opted_in_at: null, api_key_hash: null }, "prior");
  expect(queries[4]!.calls).toContainEqual(["is", "ban_reason", null]);
  expect(queries[4]!.calls).toContainEqual(["eq", "updated_at", "prior"]);
});

it("recovers a Supabase unique race with the original message, scoped to sender and thread", async () => {
  const m = { thread_id: "t", from_x_user_id: "2", kind: "update" as const, needs_human: false, message: { messageId: "same" } };
  const conflict = { data: null, error: { code: "23505", message: "duplicate key" } };
  const { db, queries } = mockClient([ok(null), conflict, ok({ ...m, id: "winner" })]);
  expect((await new SupabaseStore(db).insertMessage(m)).id).toBe("winner");
  expect(queries[2]!.calls).toEqual(expect.arrayContaining([["eq", "thread_id", "t"], ["eq", "from_x_user_id", "2"], ["eq", "message->>messageId", "same"]]));
});

it("uses the service-only transactional RPC for conditional Supabase messages", async () => {
  const m = { thread_id: "t", from_x_user_id: "2", kind: "update" as const, needs_human: false, message: { messageId: "same" } };
  const db = { rpc: async (fn: string, args: any) => {
    expect(fn).toBe("mesh_append_message");
    expect(args).toMatchObject({ p_message: m, p_expected: "version", p_patch: { status: "completed" }, p_limit: 500 });
    return ok({ conflict: true });
  } };
  const s = new SupabaseStore(db as unknown as SupabaseClient);
  await expect(s.insertMessage(m, { limitBytes: 500, transition: { expected: "version", patch: { status: "completed" } } })).rejects.toMatchObject({ code: "stale_thread" });
});
