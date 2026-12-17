import { describe, expect, it } from "vitest";
import { handleA2A } from "../src/a2a.js";
import { testConfig } from "../src/config.js";
import { Mesh, type CallContext } from "../src/mesh.js";
import { MemoryStore, SqliteStore } from "../src/store.js";
import { call, register, trio } from "./helpers.js";
import { a2aMessage } from "./http-helpers.js";

async function group(kind: string, ids = ["2", "3"]) {
  const store = kind === "memory" ? new MemoryStore() : new SqliteStore(":memory:");
  const mesh = new Mesh(store, testConfig());
  const { alice, bob, carol } = await trio(mesh);
  const thread = await mesh.propose(await mesh.auth(alice.ctx), "group", ids);
  const id = thread.id;
  const vote = (ctx: CallContext, accept: boolean) => call(mesh, ctx, "accept_goal", { thread_id: id, accept });
  const leave = (ctx: CallContext) => call(mesh, ctx, "leave_thread", { thread_id: id });
  const rpc = async (ctx: CallContext, method: string, params: unknown = { id }) =>
    (await handleA2A(mesh, ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }))).body as any;
  return { mesh, store, id, alice, bob, carol, vote, leave, rpc };
}

describe.each(["memory", "sqlite"])("group participation (%s)", (kind) => {
  it("keeps a declined proposal pending for the others and closes after the last departure", async () => {
    const { mesh, id, alice, bob, carol, vote, leave, rpc } = await group(kind);
    expect((await vote(alice.ctx, false)).body.error).toBe("conflict");
    expect((await vote(bob.ctx, false)).body.thread).toMatchObject({ status: "proposed", waiting_on: ["3"], declined_by: ["2"] });
    expect((await vote(bob.ctx, true)).body.error).toBe("not_found");
    expect((await rpc(bob.ctx, "tasks/get")).error.code).toBe(-32001);
    expect((await call(mesh, bob.ctx, "list_threads")).body.threads).toEqual([]);
    const other = await register(mesh, "4", "eve");
    expect((await leave(other.ctx)).body.error).toBe("not_found");
    expect((await leave(carol.ctx)).body.thread).toMatchObject({ status: "declined", left_by: ["3"] });
    expect((await mesh.store.getThread(id))?.status).toBe("declined");
    expect((await leave(alice.ctx)).body.error).toBe("conflict");
  });

  it("handles concurrent replies and prevents a departed member from reading, posting, canceling or receiving drafts", async () => {
    const { mesh, id, alice, bob, carol, vote, leave, rpc } = await group(kind);
    await Promise.all([vote(bob.ctx, true), vote(carol.ctx, true)]);
    expect((await mesh.store.getThread(id))?.status).toBe("active");
    await call(mesh, alice.ctx, "escalate_to_human", { thread_id: id, question: "ok?" });
    const out = await rpc(bob.ctx, "tasks/leave");
    expect(out.result.metadata).toMatchObject({ mesh_status: "input_required", left_by: ["2"] });
    expect((await rpc(bob.ctx, "tasks/cancel")).error.code).toBe(-32001);
    for (const name of ["post_update", "read_thread"]) {
      expect((await call(mesh, bob.ctx, name, { thread_id: id, text: "hi" })).body.error).toBe("not_found");
    }
    expect((await call(mesh, alice.ctx, "propose_payment", { thread_id: id, amount: 1, memo: "", to_x_handle: "bob" })).body.error).toBe("forbidden");
    expect((await leave(carol.ctx)).body.thread.status).toBe("declined");
  });

  it("lets the initiator leave and counts only remaining invitees", async () => {
    const { id, alice, bob, carol, vote, leave, rpc } = await group(kind);
    expect((await leave(alice.ctx)).body.thread.status).toBe("proposed");
    const d = await rpc(bob.ctx, "message/send", a2aMessage("no", { taskId: id, metadata: { accept: false } }));
    expect(d.result.metadata).toMatchObject({ mesh_status: "proposed", declined_by: ["2"], left_by: ["1"] });
    expect((await vote(carol.ctx, true)).body.thread.status).toBe("active");
    expect((await leave(carol.ctx)).body.thread.status).toBe("declined");
  });

  it("retains simultaneous decisions from every invitee in a large group", async () => {
    const { mesh, alice, bob, carol } = await group(kind);
    const people = [bob, carol];
    for (let n = 4; n <= 10; n++) people.push(await register(mesh, String(n), "p" + n));
    const ids = people.map((a) => a.id);
    const t = await mesh.propose(await mesh.auth(alice.ctx), "roundtable", ids, { followerIds: ids, followingIds: ids });
    const voters = await Promise.all(people.map((p) => mesh.auth(p.ctx)));
    const responses = await Promise.allSettled(voters.map((a, i) => mesh.accept(a, t.id, i % 2 === 0)));
    expect(responses.every((r) => r.status === "fulfilled")).toBe(true);
    const result = await mesh.store.getThread(t.id);
    expect(result?.status).toBe("active");
    expect(result?.declined_by.sort()).toEqual(["3", "5", "7", "9"]);
    expect(result?.accepted_by.sort()).toEqual(["1", "10", "2", "4", "6", "8"]);
  });

  it("closes on two concurrent declines or a sole counterparty leaving", async () => {
    const g = await group(kind);
    await Promise.all([g.vote(g.bob.ctx, false), g.vote(g.carol.ctx, false)]);
    const t = await g.store.getThread(g.id);
    expect(t?.status).toBe("declined");
    expect(t?.declined_by.sort()).toEqual(["2", "3"]);
    const pair = await group(kind, ["2"]);
    expect((await pair.leave(pair.bob.ctx)).body.thread.status).toBe("declined");
  });
});
