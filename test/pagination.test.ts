// Tests for cursor-based pagination and updated_since filtering on list_threads / read_thread
// (MCP tools and A2A tasks/list & tasks/get), across MemoryStore and SqliteStore.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { handleA2A } from "../src/a2a.js";
import { testConfig } from "../src/config.js";
import { Mesh } from "../src/mesh.js";
import { MemoryStore, SqliteStore, type Store } from "../src/store.js";
import { call, register } from "./helpers.js";

const tmp = mkdtempSync(join(tmpdir(), "x-agent-mesh-page-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
let seq = 0;

function a2aCall(mesh: Mesh, ctx: { ip: string; apiKey?: string }, method: string, params?: unknown) {
  return handleA2A(mesh, ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }));
}

describe.each(["memory", "sqlite"] as const)("pagination & filtering (%s)", (kind) => {
  const makeStore = (): { store: Store; cleanup: () => void } => {
    if (kind === "memory") return { store: new MemoryStore(), cleanup: () => {} };
    const s = new SqliteStore(join(tmp, `page-${++seq}.db`));
    return { store: s, cleanup: () => s.close() };
  };

  it("paginates list_threads (MCP) and tasks/list (A2A) with opaque cursors and updated_since", async () => {
    const { store, cleanup } = makeStore();
    try {
      const mesh = new Mesh(store, testConfig());
      const alice = await register(mesh, "1", "alice");
      const bob = await register(mesh, "2", "bob");
      await call(mesh, alice.ctx, "list_mutual_agents", { follower_ids: ["2"], following_ids: ["2"] });

      // Create 7 threads; accept the odd ones so we can test status + updated_since + pagination
      const created: { id: string; updated_at: string; status: string }[] = [];
      for (let i = 0; i < 7; i++) {
        const p = await call(mesh, alice.ctx, "propose_goal", { goal: `Goal ${i}`, participant_x_user_ids: ["2"] });
        let thread = p.body.thread;
        if (i % 2 === 1) {
          const acc = await call(mesh, bob.ctx, "accept_goal", { thread_id: thread.thread_id, accept: true });
          thread = acc.body.thread;
        }
        created.push({ id: thread.thread_id, updated_at: thread.updated_at, status: thread.status });
      }

      // Backward-compatible default (no cursor, no limit) returns all 7 newest-first and next_cursor: null
      const all = await call(mesh, alice.ctx, "list_threads");
      expect(all.isError).toBe(false);
      expect(all.body.threads.map((t: any) => t.thread_id)).toEqual([...created].reverse().map((c) => c.id));
      expect(all.body.next_cursor).toBeNull();

      // Walk all 7 threads with limit=3 via MCP list_threads
      const walkedMcp: string[] = [];
      let cursor: string | undefined;
      let pages = 0;
      for (;;) {
        const page = await call(mesh, alice.ctx, "list_threads", { limit: 3, ...(cursor ? { cursor } : {}) });
        expect(page.isError).toBe(false);
        walkedMcp.push(...page.body.threads.map((t: any) => t.thread_id));
        pages++;
        if (!page.body.next_cursor) break;
        cursor = page.body.next_cursor;
      }
      expect(pages).toBe(3); // 3 + 3 + 1
      expect(walkedMcp).toEqual([...created].reverse().map((c) => c.id));

      // Walk all 7 threads with limit=2 via A2A tasks/list
      const walkedA2a: string[] = [];
      let a2aCursor: string | undefined;
      for (;;) {
        const res = await a2aCall(mesh, alice.ctx, "tasks/list", { limit: 2, ...(a2aCursor ? { cursor: a2aCursor } : {}) });
        const body = res.body as { result: { tasks: { id: string }[]; next_cursor: string | null } };
        walkedA2a.push(...body.result.tasks.map((t) => t.id));
        if (!body.result.next_cursor) break;
        a2aCursor = body.result.next_cursor;
      }
      expect(walkedA2a).toEqual(walkedMcp);

      // updated_since filter (inclusive): pick the 4th created thread's updated_at -> should return 4 threads (indices 3..6)
      const since = created[3]!.updated_at;
      const filtered = await call(mesh, alice.ctx, "list_threads", { updated_since: since });
      expect(filtered.isError).toBe(false);
      expect(filtered.body.threads.map((t: any) => t.thread_id)).toEqual(created.slice(3).reverse().map((c) => c.id));

      // Combine status + updated_since + limit + cursor
      const activeSince = await call(mesh, alice.ctx, "list_threads", { status: "active", updated_since: since, limit: 1 });
      expect(activeSince.body.threads.map((t: any) => t.thread_id)).toEqual([created[5]!.id]);
      expect(activeSince.body.next_cursor).toBeTruthy();
      const activeSince2 = await call(mesh, alice.ctx, "list_threads", { status: "active", updated_since: since, limit: 1, cursor: activeSince.body.next_cursor });
      expect(activeSince2.body.threads.map((t: any) => t.thread_id)).toEqual([created[3]!.id]);
      expect(activeSince2.body.next_cursor).toBeNull();

      // Rejects invalid cursor, tampered/injection cursors, and permissive non-ISO updated_since
      const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
      const injectedThreadCursor = b64({ v: 1, u: "2026-01-01 (x),id.not.is.null", i: "00000000-0000-4000-8000-000000000001" });
      const offsetThreadCursor = b64({ v: 1, u: "2026-01-01T00:00:00+02:00", i: "00000000-0000-4000-8000-000000000001" });
      const extraFieldCursor = b64({ v: 1, u: "2026-01-01T00:00:00Z", i: "00000000-0000-4000-8000-000000000001", x: 1 });
      for (const bad of ["not-a-valid-cursor", injectedThreadCursor, offsetThreadCursor, extraFieldCursor, `${activeSince.body.next_cursor}!!!`]) {
        expect((await call(mesh, alice.ctx, "list_threads", { cursor: bad })).body.error, bad).toBe("invalid");
      }
      for (const badDate of ["not-a-date", "Jan 1 2026", "2026-01-01,id.neq.0", "1"]) {
        expect((await call(mesh, alice.ctx, "list_threads", { updated_since: badDate })).body.error, badDate).toBe("invalid");
      }
      const badA2a = await a2aCall(mesh, alice.ctx, "tasks/list", { cursor: injectedThreadCursor });
      expect((badA2a.body as any).error.code).toBe(-32602);
      // tasks/list accepts null or omitted params
      const nullParams = await a2aCall(mesh, alice.ctx, "tasks/list", null);
      expect((nullParams.body as any).result.tasks).toHaveLength(7);
    } finally {
      cleanup();
    }
  });

  it("paginates read_thread (MCP) and tasks/get (A2A) backward through message history with opaque cursors", async () => {
    const { store, cleanup } = makeStore();
    try {
      const mesh = new Mesh(store, testConfig());
      const alice = await register(mesh, "1", "alice");
      const bob = await register(mesh, "2", "bob");
      const prop = await call(mesh, alice.ctx, "propose_goal", {
        goal: "Msg 0 (proposal)",
        participant_x_user_ids: ["2"],
        follower_ids: ["2"],
        following_ids: ["2"],
      });
      const tid = prop.body.thread.thread_id as string;
      await call(mesh, bob.ctx, "accept_goal", { thread_id: tid, accept: true }); // Msg 1 (accept)
      for (let i = 2; i <= 6; i++) {
        await call(mesh, i % 2 === 0 ? alice.ctx : bob.ctx, "post_update", { thread_id: tid, text: `Update ${i}` });
      }
      // Total 7 messages: [proposal, accept, Update 2, Update 3, Update 4, Update 5, Update 6]
      const full = await call(mesh, alice.ctx, "read_thread", { thread_id: tid });
      expect(full.body.messages).toHaveLength(7);
      expect(full.body.next_cursor).toBeNull();
      const expectedIds = full.body.messages.map((m: any) => m.message_id);

      // Walk backward in pages of 3 via MCP read_thread
      const mcpPages: string[][] = [];
      let cursor: string | undefined;
      for (;;) {
        const p = await call(mesh, alice.ctx, "read_thread", { thread_id: tid, limit: 3, ...(cursor ? { cursor } : {}) });
        expect(p.isError).toBe(false);
        mcpPages.push(p.body.messages.map((m: any) => m.message_id));
        if (!p.body.next_cursor) break;
        cursor = p.body.next_cursor;
      }
      expect(mcpPages.map((p) => p.length)).toEqual([3, 3, 1]);
      // Reassembling oldest-page-first gives the exact full chronological history with zero gaps/dupes
      expect(mcpPages.reverse().flat()).toEqual(expectedIds);

      // Walk backward in pages of 2 via A2A tasks/get
      const a2aPages: string[][] = [];
      let a2aCursor: string | undefined;
      for (;;) {
        const res = await a2aCall(mesh, alice.ctx, "tasks/get", { id: tid, historyLength: 2, ...(a2aCursor ? { cursor: a2aCursor } : {}) });
        const task = (res.body as any).result;
        a2aPages.push(task.history.map((m: any) => m.parts[0].text));
        if (!task.metadata.next_cursor) break;
        a2aCursor = task.metadata.next_cursor;
      }
      expect(a2aPages.map((p) => p.length)).toEqual([2, 2, 2, 1]);
      expect(a2aPages.reverse().flat()).toEqual([
        "Msg 0 (proposal)",
        "Accepted the goal.",
        "Update 2",
        "Update 3",
        "Update 4",
        "Update 5",
        "Update 6",
      ]);

      // Rejects invalid cursor, tampered injection cursor, and cross-thread cursor reuse
      expect((await call(mesh, alice.ctx, "read_thread", { thread_id: tid, cursor: "bad-cursor" })).body.error).toBe("invalid");
      const badGet = await a2aCall(mesh, alice.ctx, "tasks/get", { id: tid, cursor: "bad-cursor" });
      expect((badGet.body as any).error.code).toBe(-32602);
      const badGetZero = await a2aCall(mesh, alice.ctx, "tasks/get", { id: tid, historyLength: 0, cursor: "bad-cursor" });
      expect((badGetZero.body as any).error.code).toBe(-32602);

      // Cursor from thread 1 must be rejected on thread 2
      const prop2 = await call(mesh, alice.ctx, "propose_goal", { goal: "Second thread", participant_x_user_ids: ["2"] });
      const tid2 = prop2.body.thread.thread_id as string;
      const p1First = await call(mesh, alice.ctx, "read_thread", { thread_id: tid, limit: 2 });
      expect(p1First.body.next_cursor).toBeTruthy();
      expect((await call(mesh, alice.ctx, "read_thread", { thread_id: tid2, cursor: p1First.body.next_cursor })).body.error).toBe("invalid");
      const crossA2a = await a2aCall(mesh, alice.ctx, "tasks/get", { id: tid2, cursor: p1First.body.next_cursor });
      expect((crossA2a.body as any).error.code).toBe(-32602);
    } finally {
      cleanup();
    }
  });

  it("paginates deterministically without skipping rows when timestamps tie", async () => {
    const { store, cleanup } = makeStore();
    try {
      const mesh = new Mesh(store, testConfig());
      const alice = await register(mesh, "1", "alice");
      await register(mesh, "2", "bob");
      const p1 = await call(mesh, alice.ctx, "propose_goal", {
        goal: "Tied A", participant_x_user_ids: ["2"], follower_ids: ["2"], following_ids: ["2"],
      });
      const p2 = await call(mesh, alice.ctx, "propose_goal", {
        goal: "Tied B", participant_x_user_ids: ["2"],
      });
      const id1 = p1.body.thread.thread_id as string;
      const id2 = p2.body.thread.thread_id as string;

      // Force identical updated_at on both threads and identical created_at on two messages in id1
      const tieTs = "2026-12-17T10:00:00.000Z";
      await store.insertMessage({ thread_id: id1, from_x_user_id: "1", kind: "update", needs_human: false, message: { kind: "message", role: "agent", parts: [{ kind: "text", text: "Second msg" }], messageId: "m-tie-2" } });
      if (store instanceof SqliteStore) {
        (store as any).db.prepare("update mesh_threads set updated_at = ? where id in (?, ?)").run(tieTs, id1, id2);
        (store as any).db.prepare("update mesh_messages set created_at = ? where thread_id = ?").run(tieTs, id1);
      } else {
        for (const id of [id1, id2]) (store as any).threads.get(id).updated_at = tieTs;
        for (const m of (store as any).messages) if (m.thread_id === id1) m.created_at = tieTs;
      }

      // Thread pagination: limit=1 across 2 tied threads must visit both without skipping or duplicating
      const tPage1 = await call(mesh, alice.ctx, "list_threads", { limit: 1 });
      expect(tPage1.body.threads).toHaveLength(1);
      expect(tPage1.body.next_cursor).toBeTruthy();
      const tPage2 = await call(mesh, alice.ctx, "list_threads", { limit: 1, cursor: tPage1.body.next_cursor });
      expect(tPage2.body.threads).toHaveLength(1);
      expect(tPage2.body.next_cursor).toBeNull();
      expect(new Set([tPage1.body.threads[0].thread_id, tPage2.body.threads[0].thread_id])).toEqual(new Set([id1, id2]));

      // Message pagination: limit=1 across 2 tied messages must visit both without skipping or duplicating
      const mPage1 = await call(mesh, alice.ctx, "read_thread", { thread_id: id1, limit: 1 });
      expect(mPage1.body.messages).toHaveLength(1);
      expect(mPage1.body.next_cursor).toBeTruthy();
      const mPage2 = await call(mesh, alice.ctx, "read_thread", { thread_id: id1, limit: 1, cursor: mPage1.body.next_cursor });
      expect(mPage2.body.messages).toHaveLength(1);
      expect(mPage2.body.next_cursor).toBeNull();
      expect(mPage1.body.messages[0].message_id).not.toBe(mPage2.body.messages[0].message_id);
    } finally {
      cleanup();
    }
  });
});
