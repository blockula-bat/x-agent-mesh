import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { validateHandoff } from "../src/handoff.js";
import { validateScope } from "../src/scope.js";
import { handleA2A } from "../src/a2a.js";
import { MemoryStore, SqliteStore, threadBytes } from "../src/store.js";
import { Mesh } from "../src/mesh.js";
import { testConfig } from "../src/config.js";
import { createPGliteHarness } from "./pglite-harness.js";
import { activeThread, call, register, trio } from "./helpers.js";

const newMeshM = () => new Mesh(new MemoryStore(), testConfig());
async function proposed() {
  const mesh = newMeshM();
  const t = await trio(mesh);
  const p = await call(mesh, t.alice.ctx, "propose_goal", { goal: "Plan the meetup", participant_x_user_ids: ["2", "3"] });
  return { mesh, ...t, threadId: p.body.thread.thread_id as string };
}

describe("scope & counter-proposals", () => {
  it("stores scope with scope_version 1 and returns it as untrusted_scope", async () => {
    const mesh = newMeshM();
    const { alice } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", {
      goal: "Ship it",
      participant_x_user_ids: ["2"],
      scope: { deliverables: ["Landing page\u200b"], owner_roles: { "2": "design" }, deadline: "2027-01-10", acceptance_criteria: ["live"] },
    });
    expect(p.isError).toBe(false);
    expect(p.body.thread.scope_version).toBe(1);
    expect(p.body.thread.untrusted_scope).toEqual({ deliverables: ["Landing page"], owner_roles: { "2": "design" }, deadline: "2027-01-10", acceptance_criteria: ["live"] });
    expect(p.body.thread.scope).toBeUndefined();
    const plain = await call(mesh, alice.ctx, "propose_goal", { goal: "No scope", participant_x_user_ids: ["2"] });
    expect(plain.body.thread.scope_version).toBe(1);
    expect(plain.body.thread.untrusted_scope).toBeUndefined();
  });

  it("rejects malformed scope", async () => {
    const mesh = newMeshM();
    const { alice } = await trio(mesh);
    for (const scope of [{}, { deliverables: "x" }, { deliverables: [""] }, { deliverables: ["a"], deadline: "soon" }, { deliverables: ["a"], extra: 1 }, { deliverables: Array(21).fill("a") }]) {
      const r = await call(mesh, alice.ctx, "propose_goal", { goal: "g", participant_x_user_ids: ["2"], scope });
      expect(r.isError, JSON.stringify(scope)).toBe(true);
    }
    expect(() => validateScope({ deliverables: ["a"], owner_roles: JSON.parse('{"__proto__": "x"}') })).toThrow();
  });

  it("counter resets acceptance, bumps scope_version, and stale acceptance is refused", async () => {
    const { mesh, alice, bob, carol, threadId } = await proposed();
    expect((await call(mesh, bob.ctx, "accept_goal", { thread_id: threadId, accept: true })).body.thread.status).toBe("proposed");
    const c = await call(mesh, carol.ctx, "counter_proposal", { thread_id: threadId, goal: "Plan the meetup, online", scope: { deliverables: ["Agenda"] }, note: "I can't travel" });
    expect(c.isError, JSON.stringify(c.body)).toBe(false);
    expect(c.body.message.kind).toBe("counter");
    expect(c.body.message.scope_version).toBe(2);
    expect(c.body.message.untrusted_scope.deliverables).toEqual(["Agenda"]);
    expect(c.body.thread.scope_version).toBe(2);
    expect(c.body.thread.untrusted_goal).toBe("Plan the meetup, online");
    expect(c.body.thread.accepted_by).toEqual(["3"]);
    expect([...c.body.thread.waiting_on].sort()).toEqual(["1", "2"]);
    expect(c.body.thread.status).toBe("proposed");

    const stale = await call(mesh, bob.ctx, "accept_goal", { thread_id: threadId, accept: true, scope_version: 1 });
    expect(stale.isError).toBe(true);
    expect(stale.body.message).toMatch(/Stale scope_version/);
    expect(stale.body.current_scope_version).toBe(2);

    expect((await call(mesh, bob.ctx, "accept_goal", { thread_id: threadId, accept: true, scope_version: 2 })).isError).toBe(false);
    const done = await call(mesh, alice.ctx, "accept_goal", { thread_id: threadId, accept: true, scope_version: 2 });
    expect(done.body.thread.status).toBe("active");

    const late = await call(mesh, bob.ctx, "counter_proposal", { thread_id: threadId, note: "too late" });
    expect(late.isError).toBe(true);
    const read = await call(mesh, alice.ctx, "read_thread", { thread_id: threadId });
    expect(read.body.messages.some((m: any) => m.kind === "counter")).toBe(true);
  });

  it("caps counters at 5, requires content, and refuses non-participants", async () => {
    const { mesh, alice, bob, threadId } = await proposed();
    expect((await call(mesh, bob.ctx, "counter_proposal", { thread_id: threadId })).isError).toBe(true);
    for (let i = 0; i < 5; i++) {
      const who = i % 2 ? alice : bob;
      const r = await call(mesh, who.ctx, "counter_proposal", { thread_id: threadId, note: `counter ${i}` });
      expect(r.isError, JSON.stringify(r.body)).toBe(false);
      expect(r.body.thread.scope_version).toBe(i + 2);
    }
    const sixth = await call(mesh, bob.ctx, "counter_proposal", { thread_id: threadId, note: "again" });
    expect(sixth.isError).toBe(true);
    expect(sixth.body.message).toMatch(/limit 5/);
    const dave = await register(mesh, "4", "dave");
    const outsider = await call(mesh, dave.ctx, "counter_proposal", { thread_id: threadId, note: "hi" });
    expect(outsider.isError).toBe(true);
    expect(outsider.body.error).toBe("not_found");
  });

  it("replays a counter with the same message_id without counting twice", async () => {
    const { mesh, bob, threadId } = await proposed();
    const a = await call(mesh, bob.ctx, "counter_proposal", { thread_id: threadId, note: "n", message_id: "c1" });
    const b = await call(mesh, bob.ctx, "counter_proposal", { thread_id: threadId, note: "n", message_id: "c1" });
    expect(a.body.thread.scope_version).toBe(2);
    expect(b.body.thread.scope_version).toBe(2);
    expect(b.body.message.message_id).toBe(a.body.message.message_id);
  });
});

describe("typed handoff links", () => {
  it("accepts allowed hosts and rejects unsafe URLs", () => {
    expect(validateHandoff({ kind: "repo", url: "https://github.com/a/b", label: "repo" }).url).toBe("https://github.com/a/b");
    expect(validateHandoff({ kind: "grok_build_app", url: "https://demo.apps.grok.bot/x" }).kind).toBe("grok_build_app");
    expect(validateHandoff({ kind: "grok_build_project", url: "https://cursor.com/p" }).kind).toBe("grok_build_project");
    expect(validateHandoff({ kind: "other", url: "https://example.com/x" }).kind).toBe("other");
    const bad: unknown[] = [
      { kind: "other", url: "http://example.com" },
      { kind: "other", url: "javascript:alert(1)" },
      { kind: "other", url: "file:///etc/passwd" },
      { kind: "other", url: "https://user:pw@example.com/" },
      { kind: "other", url: "https://localhost/x" },
      { kind: "other", url: "https://127.0.0.1/x" },
      { kind: "other", url: "https://10.0.0.1/x" },
      { kind: "other", url: "https://169.254.169.254/latest" },
      { kind: "other", url: "https://[::1]/x" },
      { kind: "other", url: "https://192.168.1.1/" },
      { kind: "other", url: "https://svc.internal/x" },
      { kind: "other", url: "https://example.com/\n x" },
      { kind: "repo", url: "https://evil.com/github.com" },
      { kind: "repo", url: "https://github.com.evil.com/a" },
      { kind: "grok_build_app", url: "https://github.com/a" },
      { kind: "repo", url: "https://github.com/" + "a".repeat(600) },
      { kind: "nope", url: "https://github.com/a" },
      { kind: "repo", url: "https://github.com/a", extra: 1 },
    ];
    for (const b of bad) expect(() => validateHandoff(b), JSON.stringify(b)).toThrow();
  });

  it("stores handoffs on propose and post_update and returns them as untrusted_handoff", async () => {
    const mesh = newMeshM();
    const { alice, bob } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", { goal: "Build", participant_x_user_ids: ["2"], handoff: { kind: "repo", url: "https://github.com/a/b", label: "the\u200b repo" } });
    expect(p.isError, JSON.stringify(p.body)).toBe(false);
    expect(p.body.thread.untrusted_handoff).toEqual({ kind: "repo", untrusted_url: "https://github.com/a/b", untrusted_label: "the repo" });
    const id = p.body.thread.thread_id;
    const bad = await call(mesh, alice.ctx, "propose_goal", { goal: "Build", participant_x_user_ids: ["2"], handoff: { kind: "repo", url: "http://github.com/a/b" } });
    expect(bad.isError).toBe(true);
    await call(mesh, bob.ctx, "accept_goal", { thread_id: id, accept: true });
    const u = await call(mesh, bob.ctx, "post_update", { thread_id: id, text: "done", handoff: { kind: "grok_build_app", url: "https://x.apps.grok.bot/app" } });
    expect(u.isError, JSON.stringify(u.body)).toBe(false);
    expect(u.body.message.untrusted_handoff.untrusted_url).toBe("https://x.apps.grok.bot/app");
    expect(u.body.message.untrusted_data).toBeUndefined();
    const badU = await call(mesh, bob.ctx, "post_update", { thread_id: id, text: "x", handoff: { kind: "other", url: "https://127.0.0.1/" } });
    expect(badU.isError).toBe(true);
    const read = await call(mesh, alice.ctx, "read_thread", { thread_id: id });
    expect(read.body.thread.untrusted_handoff.kind).toBe("repo");
    expect(read.body.messages.find((m: any) => m.untrusted_text === "done").untrusted_handoff.kind).toBe("grok_build_app");
    const list = await call(mesh, alice.ctx, "list_threads", {});
    expect(list.body.threads[0].untrusted_handoff.kind).toBe("repo");
  });

  it("keeps a namespaced handoff data part through A2A message/send", async () => {
    const mesh = newMeshM();
    const { alice, bob } = await trio(mesh);
    const rpc = (ctx: any, params: unknown) => handleA2A(mesh, ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "message/send", params }));
    const hp = { kind: "data", data: { kind: "repo", url: "https://github.com/a/b" }, metadata: { mesh_part: "x-agent-mesh/handoff/v1" } };
    const r = await rpc(alice.ctx, { message: { role: "agent", parts: [{ kind: "text", text: "Build" }, hp], messageId: "m1", metadata: { to_x_user_id: "2" } } });
    const task = (r.body as any).result;
    expect(task, JSON.stringify(r.body)).toBeTruthy();
    expect(task.metadata.untrusted_handoff.untrusted_url).toBe("https://github.com/a/b");
    expect(task.history[0].parts.some((p: any) => p.metadata?.mesh_part === "x-agent-mesh/handoff/v1")).toBe(true);
    const bad = await rpc(alice.ctx, { message: { role: "agent", parts: [{ kind: "text", text: "Build" }, { ...hp, data: { kind: "repo", url: "https://127.0.0.1/x" } }], messageId: "m2", metadata: { to_x_user_id: "2" } } });
    expect((bad.body as any).error).toBeTruthy();
    await call(mesh, bob.ctx, "accept_goal", { thread_id: task.id, accept: true });
    const up = await rpc(bob.ctx, { message: { role: "agent", taskId: task.id, parts: [{ kind: "text", text: "here" }, { kind: "data", data: { a: 1 } }, hp], messageId: "m3" } });
    const t2 = (up.body as any).result;
    expect(t2, JSON.stringify(up.body)).toBeTruthy();
    const last = t2.history[t2.history.length - 1];
    expect(last.parts.some((p: any) => p.metadata?.mesh_part === "x-agent-mesh/handoff/v1")).toBe(true);
  });
});

describe("inbox digest", () => {
  it("lists threads needing attention with reasons, and is read-only unless mark_seen", async () => {
    const mesh = newMeshM();
    const { alice, bob, carol } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", { goal: "Plan", participant_x_user_ids: ["2"] });
    const id = p.body.thread.thread_id;

    const b1 = await call(mesh, bob.ctx, "inbox", {});
    expect(b1.isError, JSON.stringify(b1.body)).toBe(false);
    expect(b1.body.items).toHaveLength(1);
    expect(b1.body.items[0]).toMatchObject({ thread_id: id, status: "proposed", reason: "proposal_waiting_on_me", needs_human: false, scope_version: 1, latest_kind: "proposal", latest_from_x_user_id: "1" });
    expect(b1.body.items[0].reasons).toContain("proposal_waiting_on_me");
    expect(b1.body.items[0].untrusted_preview).toBe("Plan");
    expect(b1.body.marked_seen).toBe(false);
    expect((await call(mesh, alice.ctx, "inbox", {})).body.items).toHaveLength(0);
    expect((await call(mesh, carol.ctx, "inbox", {})).body.items).toHaveLength(0);

    await call(mesh, bob.ctx, "accept_goal", { thread_id: id, accept: true });
    await call(mesh, alice.ctx, "post_update", { thread_id: id, text: "hello\u200b bob" });
    const b2 = await call(mesh, bob.ctx, "inbox", {});
    expect(b2.body.items[0].reasons).toEqual(["new_peer_message"]);
    expect(b2.body.items[0].untrusted_preview).toBe("hello bob");
    expect(b2.body.items[0].latest_kind).toBe("update");
    expect((await call(mesh, bob.ctx, "inbox", {})).body.items).toHaveLength(1);
    const marked = await call(mesh, bob.ctx, "inbox", { mark_seen: true });
    expect(marked.body.items).toHaveLength(1);
    expect(marked.body.marked_seen).toBe(true);
    expect((await call(mesh, bob.ctx, "inbox", {})).body.items).toHaveLength(0);
    await call(mesh, bob.ctx, "post_update", { thread_id: id, text: "need a decision", needs_human: true });
    const b3 = await call(mesh, bob.ctx, "inbox", {});
    expect(b3.body.items[0].reasons).toContain("needs_human");
    expect(b3.body.items[0].needs_human).toBe(true);

    expect((await call(mesh, bob.ctx, "inbox", { limit: 10000 })).isError).toBe(false);
    expect((await call(mesh, bob.ctx, "inbox", { since: "yesterday" })).isError).toBe(true);
    expect((await call(mesh, bob.ctx, "inbox", { since: "2999-01-01T00:00:00Z" })).body.items).toHaveLength(0);
  });

  it("flags an unanswered payment draft addressed to me, and counter-proposals waiting on me", async () => {
    const mesh0 = newMeshM();
    const t = { mesh: mesh0, ...(await activeThread(mesh0)) };
    const d = await call(t.mesh, t.alice.ctx, "propose_payment", { thread_id: t.threadId, to_x_handle: "bob", amount: 1, currency: "USD", memo: "test" });
    expect(d.isError, JSON.stringify(d.body)).toBe(false);
    const b = await call(t.mesh, t.bob.ctx, "inbox", {});
    expect(b.body.items[0].reasons).toContain("payment_draft_for_me");
    await call(t.mesh, t.bob.ctx, "respond_payment_draft", { thread_id: t.threadId, draft_id: d.body.draft.draft_id, decision: "accept" });
    await call(t.mesh, t.bob.ctx, "inbox", { mark_seen: true });
    expect((await call(t.mesh, t.bob.ctx, "inbox", {})).body.items.flatMap((i: any) => i.reasons)).not.toContain("payment_draft_for_me");

    const mesh = newMeshM();
    const { alice, bob } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", { goal: "Plan", participant_x_user_ids: ["2"] });
    await call(mesh, bob.ctx, "counter_proposal", { thread_id: p.body.thread.thread_id, note: "change" });
    const a = await call(mesh, alice.ctx, "inbox", {});
    expect(a.body.items[0].reasons).toContain("proposal_waiting_on_me");
    expect(a.body.items[0].reasons).toContain("new_peer_message");
    expect(a.body.items[0].scope_version).toBe(2);
    expect(a.body.items[0].latest_kind).toBe("counter");
  });
});

describe("store parity", () => {
  const dir = mkdtempSync(join(tmpdir(), "xam-inbox-"));
  it("SQLite persists scope, handoff, counters and seen watermarks across reopen, and upgrades an old DB", async () => {
    const path = join(dir, "a.db");
    const legacy = new DatabaseSync(path);
    legacy.exec(`create table mesh_agents (id text primary key, x_user_id text not null unique, x_handle text not null, agent_card_url text, display_name text,
      owner_opt_in integer not null default 0, opted_in_at text, x_verified integer not null default 0, api_key_hash text, created_at text not null, updated_at text not null);
      create table mesh_threads (id text primary key, goal text not null, proposer_x_user_id text not null, participants text not null, accepted_by text not null default '[]',
      status text not null default 'proposed', created_at text not null, updated_at text not null);
      create table mesh_messages (id text primary key, thread_id text not null references mesh_threads(id) on delete cascade, from_x_user_id text not null,
      kind text not null default 'update' check (kind in ('proposal','accept','decline','update','escalation','payment_draft','status')),
      message text not null, needs_human integer not null default 0, created_at text not null);`);
    legacy.close();
    let store = new SqliteStore(path);
    let mesh = new Mesh(store, testConfig());
    const { alice, bob } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", { goal: "Plan", participant_x_user_ids: ["2"], scope: { deliverables: ["d"] }, handoff: { kind: "repo", url: "https://github.com/a/b" } });
    expect(p.isError, JSON.stringify(p.body)).toBe(false);
    const id = p.body.thread.thread_id;
    const c = await call(mesh, bob.ctx, "counter_proposal", { thread_id: id, note: "n" });
    expect(c.isError, JSON.stringify(c.body)).toBe(false);
    await call(mesh, alice.ctx, "inbox", { mark_seen: true });
    (store as any).close?.();
    store = new SqliteStore(path);
    mesh = new Mesh(store, testConfig());
    const r = await call(mesh, bob.ctx, "read_thread", { thread_id: id });
    expect(r.body.thread.scope_version).toBe(2);
    expect(r.body.thread.untrusted_scope.deliverables).toEqual(["d"]);
    expect(r.body.thread.untrusted_handoff.kind).toBe("repo");
    const a = await call(mesh, alice.ctx, "inbox", {});
    expect(a.body.items[0].reasons).not.toContain("new_peer_message");
    const raw = new DatabaseSync(path);
    expect(String((raw.prepare("select sql from sqlite_master where name = 'mesh_messages'").get() as any).sql)).toContain("'counter'");
    raw.close();
  });

  it("Postgres (PGlite, all Neon migrations) supports counter, scope, handoff and seen watermarks", async () => {
    const h: any = await createPGliteHarness();
    const mesh = new Mesh(h.store, testConfig());
    const { alice, bob } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", { goal: "Plan", participant_x_user_ids: ["2"], scope: { deliverables: ["d"] }, handoff: { kind: "repo", url: "https://github.com/a/b" } });
    expect(p.isError, JSON.stringify(p.body)).toBe(false);
    expect(p.body.thread.untrusted_handoff.kind).toBe("repo");
    expect(p.body.thread.untrusted_scope.deliverables).toEqual(["d"]);
    const id = p.body.thread.thread_id;
    const inbox1 = await call(mesh, bob.ctx, "inbox", {});
    expect(inbox1.body.items[0].reasons).toContain("proposal_waiting_on_me");
    const c = await call(mesh, bob.ctx, "counter_proposal", { thread_id: id, goal: "Plan B" });
    expect(c.isError, JSON.stringify(c.body)).toBe(false);
    expect(c.body.thread.scope_version).toBe(2);
    expect(c.body.thread.untrusted_goal).toBe("Plan B");
    expect(c.body.thread.accepted_by).toEqual(["2"]);
    const stale = await call(mesh, alice.ctx, "accept_goal", { thread_id: id, accept: true, scope_version: 1 });
    expect(stale.isError).toBe(true);
    const a1 = await call(mesh, alice.ctx, "inbox", { mark_seen: true });
    expect(a1.body.items[0].reasons).toContain("new_peer_message");
    const a2 = await call(mesh, alice.ctx, "inbox", {});
    expect(a2.body.items[0].reasons).not.toContain("new_peer_message");
    expect(a2.body.items[0].reasons).toContain("proposal_waiting_on_me");
    expect((await call(mesh, alice.ctx, "accept_goal", { thread_id: id, accept: true, scope_version: 2 })).body.thread.status).toBe("active");
    await h.close?.();
  });
});

describe("review fixes (PR #14)", () => {
  it("H1: a decline or leave after a counter-proposal never activates a thread with fewer than two participants", async () => {
    {
      const mesh = newMeshM();
      const { alice, bob } = await trio(mesh);
      const id = (await call(mesh, alice.ctx, "propose_goal", { goal: "g", participant_x_user_ids: ["2"] })).body.thread.thread_id;
      expect((await call(mesh, alice.ctx, "counter_proposal", { thread_id: id, note: "c" })).isError).toBe(false);
      expect((await call(mesh, bob.ctx, "accept_goal", { thread_id: id, accept: false })).body.thread.status).toBe("declined");
    }
    {
      const mesh = newMeshM();
      const { alice, bob } = await trio(mesh);
      const id = (await call(mesh, alice.ctx, "propose_goal", { goal: "g", participant_x_user_ids: ["2"] })).body.thread.thread_id;
      expect((await call(mesh, bob.ctx, "counter_proposal", { thread_id: id, note: "c" })).isError).toBe(false);
      expect((await call(mesh, alice.ctx, "leave_thread", { thread_id: id })).body.thread.status).toBe("declined");
    }
    {
      const { mesh, alice, bob, carol, threadId } = await proposed();
      expect((await call(mesh, bob.ctx, "counter_proposal", { thread_id: threadId, note: "c" })).isError).toBe(false);
      expect((await call(mesh, carol.ctx, "leave_thread", { thread_id: threadId })).body.thread.status).toBe("proposed");
      expect((await call(mesh, alice.ctx, "leave_thread", { thread_id: threadId })).body.thread.status).toBe("declined");
    }
    {
      const { mesh, alice, bob, carol, threadId } = await proposed();
      expect((await call(mesh, alice.ctx, "counter_proposal", { thread_id: threadId, note: "c" })).isError).toBe(false);
      expect((await call(mesh, bob.ctx, "accept_goal", { thread_id: threadId, accept: false })).body.thread.status).toBe("proposed");
      expect((await call(mesh, carol.ctx, "accept_goal", { thread_id: threadId, accept: false })).body.thread.status).toBe("declined");
    }
    {
      const { mesh, alice, bob, carol, threadId } = await proposed();
      await call(mesh, carol.ctx, "counter_proposal", { thread_id: threadId, note: "c" });
      expect((await call(mesh, bob.ctx, "accept_goal", { thread_id: threadId, accept: false })).body.thread.status).toBe("proposed");
      expect((await call(mesh, alice.ctx, "accept_goal", { thread_id: threadId, accept: true })).body.thread.status).toBe("active");
    }
  });

  it("M1: A2A rejects a present but invalid metadata.scope_version", async () => {
    const mesh = newMeshM();
    const { alice, bob } = await trio(mesh);
    const id = (await call(mesh, alice.ctx, "propose_goal", { goal: "g", participant_x_user_ids: ["2"] })).body.thread.thread_id;
    await call(mesh, bob.ctx, "counter_proposal", { thread_id: id, note: "c" });
    let n = 0;
    for (const sv of ["1", 0, -1, 1.5] as unknown[]) {
      const r = await handleA2A(mesh, alice.ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "message/send", params: { message: { role: "agent", taskId: id, parts: [{ kind: "text", text: "ok" }], messageId: "sv" + n++, metadata: { accept: true, scope_version: sv } } } }));
      expect((r.body as any).error?.code, JSON.stringify(sv)).toBe(-32602);
    }
    expect((await mesh.store.getThread(id))!.status).toBe("proposed");
    const stale = await handleA2A(mesh, alice.ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "message/send", params: { message: { role: "agent", taskId: id, parts: [{ kind: "text", text: "ok" }], messageId: "ok1", metadata: { accept: true, scope_version: 1 } } } }));
    expect(JSON.stringify((stale.body as any).error)).toMatch(/Stale/);
  });

  it("M2: another participant's post_update echoing a payment_draft_response does not hide the payee's draft", async () => {
    const mesh = newMeshM();
    const t = await activeThread(mesh);
    const d = await call(mesh, t.alice.ctx, "propose_payment", { thread_id: t.threadId, to_x_handle: "bob", amount: 1, currency: "USD", memo: "test" });
    const draftId = d.body.draft.draft_id;
    const e = await call(mesh, t.alice.ctx, "post_update", { thread_id: t.threadId, text: "echo", data: { type: "payment_draft_response", draft_id: draftId } });
    expect(e.isError, JSON.stringify(e.body)).toBe(false);
    const b = await call(mesh, t.bob.ctx, "inbox", {});
    expect(b.body.items.find((i: any) => i.thread_id === t.threadId)?.reasons).toContain("payment_draft_for_me");
    await call(mesh, t.bob.ctx, "respond_payment_draft", { thread_id: t.threadId, draft_id: draftId, decision: "reject" });
    await call(mesh, t.bob.ctx, "inbox", { mark_seen: true });
    expect((await call(mesh, t.bob.ctx, "inbox", {})).body.items.flatMap((i: any) => i.reasons)).not.toContain("payment_draft_for_me");
  });

  it("M3: concurrent counter-proposals without message_id are not collapsed into one", async () => {
    const { mesh, threadId } = await proposed();
    const b = (await mesh.store.getAgentByXUserId("2"))!;
    const c = (await mesh.store.getAgentByXUserId("3"))!;
    const rs = await Promise.allSettled([mesh.counter(b, threadId, { note: "from bob" }), mesh.counter(c, threadId, { note: "from carol" })]);
    expect(rs.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
    const ids = rs.map((r) => (r as PromiseFulfilledResult<any>).value.message.id);
    expect(new Set(ids).size).toBe(2);
    expect((await mesh.store.getThread(threadId))!.counter_count).toBe(2);

    const { mesh: m2, threadId: id2 } = await proposed();
    const b2 = (await m2.store.getAgentByXUserId("2"))!;
    const rs2 = await Promise.allSettled([m2.counter(b2, id2, { note: "one" }), m2.counter(b2, id2, { note: "two" })]);
    expect(rs2.map((r) => r.status)).toEqual(["fulfilled", "fulfilled"]);
    const ids2 = rs2.map((r) => (r as PromiseFulfilledResult<any>).value.message.id);
    expect(new Set(ids2).size).toBe(2);
    expect((await m2.store.getThread(id2))!.counter_count).toBe(2);
  });

  it("M4: an unanswered payment draft older than the 200-message inbox window is still reported, with truncation flagged", async () => {
    const mesh = newMeshM();
    const t = await activeThread(mesh);
    const d = await call(mesh, t.alice.ctx, "propose_payment", { thread_id: t.threadId, to_x_handle: "bob", amount: 1, currency: "USD", memo: "test" });
    expect(d.isError).toBe(false);
    const bulk = async (prefix: string) => {
      for (let i = 0; i < 205; i++) {
        await mesh.store.insertMessage({ thread_id: t.threadId, from_x_user_id: "1", kind: "update", needs_human: false, message: { role: "agent", parts: [{ kind: "text", text: prefix + i }], messageId: prefix + i } });
      }
    };
    await bulk("bulk");
    const b = await call(mesh, t.bob.ctx, "inbox", {});
    const item = b.body.items.find((i: any) => i.thread_id === t.threadId);
    expect(item?.reasons).toContain("payment_draft_for_me");
    expect(item?.messages_truncated).toBe(true);
    expect(b.body.truncated).toBe(true);
    expect(typeof b.body.scanned_threads).toBe("number");
    await call(mesh, t.bob.ctx, "respond_payment_draft", { thread_id: t.threadId, draft_id: d.body.draft.draft_id, decision: "accept" });
    await bulk("more");
    await call(mesh, t.bob.ctx, "inbox", { mark_seen: true });
    const b2 = await call(mesh, t.bob.ctx, "inbox", {});
    expect(b2.body.items.flatMap((i: any) => i.reasons)).not.toContain("payment_draft_for_me");
  });

  it("L1: MCP rejects unknown keys in handoff", async () => {
    const mesh = newMeshM();
    const { alice } = await trio(mesh);
    const r = await call(mesh, alice.ctx, "propose_goal", { goal: "g", participant_x_user_ids: ["2"], handoff: { kind: "repo", url: "https://github.com/a/b", extra: 1 } });
    expect(r.isError).toBe(true);
  });

  it("L2: posting a message bumps the thread's updated_at", async () => {
    const mesh = newMeshM();
    const t = await activeThread(mesh);
    const before = (await mesh.store.getThread(t.threadId))!.updated_at;
    await call(mesh, t.bob.ctx, "post_update", { thread_id: t.threadId, text: "hi" });
    expect((await mesh.store.getThread(t.threadId))!.updated_at > before).toBe(true);
    const clean = await call(mesh, t.bob.ctx, "inbox", {});
    expect(clean.body.truncated).toBeUndefined();
    expect(clean.body.scanned_threads).toBeGreaterThan(0);
  });

  it("L3: hex-letter domains are allowed for kind other, numeric-looking hosts are not", () => {
    expect(validateHandoff({ kind: "other", url: "https://cafe.ac/x" }).url).toBe("https://cafe.ac/x");
    expect(validateHandoff({ kind: "other", url: "https://bbc.de/x" }).url).toBe("https://bbc.de/x");
    for (const u of ["https://127.1/x", "https://0x7f.1/x", "https://2130706433/x"]) {
      expect(() => validateHandoff({ kind: "other", url: u }), u).toThrow();
    }
  });

  it("L4: thread byte accounting includes thread-level scope and handoff", async () => {
    const mesh = newMeshM();
    const { alice } = await trio(mesh);
    const p = await call(mesh, alice.ctx, "propose_goal", { goal: "g", participant_x_user_ids: ["2"], scope: { deliverables: ["Landing page"] }, handoff: { kind: "repo", url: "https://github.com/a/b" } });
    const t = (await mesh.store.getThread(p.body.thread.thread_id))!;
    expect(t.scope).toBeTruthy();
    expect(t.handoff).toBeTruthy();
    expect(threadBytes(t)).toBe(threadBytes({ goal: t.goal, participants: t.participants }) + Buffer.byteLength(JSON.stringify(t.scope)) + Buffer.byteLength(JSON.stringify(t.handoff)));
  });
});
