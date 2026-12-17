// Tests for SQLite snapshots (VACUUM INTO, 0600 permissions, retention, admin route & CLI),
// periodic pruning (invites, tickets, OAuth states, mutual cache, rate limits, old closed threads),
// and total storage cap (MESH_TOTAL_STORAGE_CAP_BYTES).
import { execFile } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { loadConfig, testConfig } from "../src/config.js";
import { Mesh } from "../src/mesh.js";
import { MemoryStore, SqliteStore, type Store } from "../src/store.js";
import { STATE_TTL_MS, TICKET_TTL_MS } from "../src/xauth.js";
import { call, register } from "./helpers.js";
import { closeServers, realFetch, serve } from "./http-helpers.js";

const execFileAsync = promisify(execFile);
const tmp = mkdtempSync(join(tmpdir(), "x-agent-mesh-durability-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
afterEach(async () => {
  await closeServers();
});

let seq = 0;
const dbFile = () => join(tmp, `db-${++seq}.db`);
const snapDir = () => join(tmp, `snaps-${++seq}`);

describe("SQLite durability & snapshots", () => {
  it("creates a consistent 0600 snapshot readable by a new SqliteStore and enforces retention", async () => {
    const file = dbFile();
    const dir = snapDir();
    const store = new SqliteStore(file);
    const mesh = new Mesh(store, testConfig());
    const alice = await register(mesh, "1", "alice");
    await register(mesh, "2", "bob");
    const proposed = await call(mesh, alice.ctx, "propose_goal", {
      goal: "Snapshot test goal",
      participant_x_user_ids: ["2"],
      follower_ids: ["2"],
      following_ids: ["2"],
    });
    expect(proposed.isError).toBe(false);

    let t = 1_800_000_000_000;
    const s1 = store.snapshot(dir, 2, t);
    const s2 = store.snapshot(dir, 2, (t += 60_000));
    const s3 = store.snapshot(dir, 2, (t += 60_000));

    // Directory is 0700 and snapshot files are 0600
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(s3.path).mode & 0o777).toBe(0o600);
    expect(s1.pruned).toBe(0);
    expect(s2.pruned).toBe(0);
    expect(s3.pruned).toBe(1);

    const remaining = readdirSync(dir).filter((f) => f.endsWith(".db"));
    expect(remaining).toHaveLength(2);
    expect(remaining).not.toContain(s1.filename);
    expect(remaining).toContain(s2.filename);
    expect(remaining).toContain(s3.filename);

    // The snapshot is a standalone readable SQLite database with all committed rows.
    const restored = new SqliteStore(s3.path);
    expect((await restored.getAgentByXUserId("1"))?.x_handle).toBe("alice");
    expect((await restored.getThread(proposed.body.thread.thread_id))?.goal).toBe("Snapshot test goal");
    restored.close();
    store.close();
  });

  it("exposes POST /admin/snapshot (audited, operator-only) and CLI snapshot command", async () => {
    const file = dbFile();
    const dir = snapDir();
    const store = new SqliteStore(file);
    const mesh = new Mesh(store, testConfig({ adminToken: "op-secret", snapshot: { dir, intervalMs: 0, retention: 3 } }));
    const base = await serve(mesh);

    // Unauthenticated rejected
    const unauth = await realFetch(`${base}/admin/snapshot`, { method: "POST" });
    expect(unauth.status).toBe(401);

    // Authenticated triggers snapshot and writes audit log
    const ok = await realFetch(`${base}/admin/snapshot`, {
      method: "POST",
      headers: { "X-Mesh-Admin-Token": "op-secret" },
    });
    expect(ok.status).toBe(200);
    const body = (await ok.json()) as { ok: boolean; filename: string; bytes: number; pruned: number };
    expect(body.ok).toBe(true);
    expect(body.filename).toMatch(/^mesh-snapshot-.*\.db$/);
    expect(body.bytes).toBeGreaterThan(0);
    expect(statSync(join(dir, body.filename)).mode & 0o777).toBe(0o600);

    const audits = await store.listAudit(10);
    expect(audits.some((a) => a.action === "db.snapshot")).toBe(true);

    // CLI `snapshot` command works end-to-end against the loopback server
    const cliPath = resolve("scripts/invite-cli.mjs");
    const { stdout } = await execFileAsync(process.execPath, [cliPath, "snapshot"], {
      env: { ...process.env, MESH_URL: base, MESH_ADMIN_TOKEN: "op-secret" },
    });
    const cliOut = JSON.parse(stdout) as { ok: boolean; filename: string };
    expect(cliOut.ok).toBe(true);
    expect(cliOut.filename).toMatch(/^mesh-snapshot-.*\.db$/);

    store.close();
  });

  it("refuses POST /admin/snapshot cleanly when not using SQLite", async () => {
    const mesh = new Mesh(new MemoryStore(), testConfig({ adminToken: "op-secret" }));
    const base = await serve(mesh);
    const res = await realFetch(`${base}/admin/snapshot`, {
      method: "POST",
      headers: { "X-Mesh-Admin-Token": "op-secret" },
    });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: string }).error).toBe("invalid");
  });

  it("rejects snapshot path traversal, symlinks, root, and scrubs OAuth PKCE secrets from snapshots", async () => {
    const file = dbFile();
    const store = new SqliteStore(file);
    try {
      // Path traversal, root, and control chars rejected by both loadConfig and store.snapshot
      for (const bad of ["../escape", `${tmp}/sub/../../escape`, "/", `${tmp}/bad\0dir`, `${tmp}/bad\ndir`]) {
        expect(() => loadConfig({ MESH_SNAPSHOT_DIR: bad }), bad).toThrow();
        expect(() => store.snapshot(bad), bad).toThrow();
      }
      // Symlink snapshot directory rejected
      const realTarget = snapDir();
      mkdirSync(realTarget, { mode: 0o700 });
      const linkDir = join(tmp, `snap-link-${++seq}`);
      symlinkSync(realTarget, linkDir);
      expect(() => store.snapshot(linkDir)).toThrow(/Unsafe snapshot directory/);

      // Pre-existing loose directory permissions (0755) are tightened to 0700 before VACUUM INTO
      const looseDir = snapDir();
      mkdirSync(looseDir, { mode: 0o755 });
      chmodSync(looseDir, 0o755);

      // Put an active PKCE verifier secret and verification ticket into SQLite
      const pkceSecret = "super-secret-pkce-verifier-9f8e7d6c5b4a32109876543210";
      await store.putOAuthState({
        state_hash: "statehash1",
        verifier: pkceSecret,
        cookie_hash: "cookiehash1",
        ticket_hash: "tickethash1",
        agent_id: "00000000-0000-4000-8000-000000000010",
        x_user_id: "1",
        expires_at: "2026-12-18T00:00:00.000Z",
        created_at: "2026-12-17T00:00:00.000Z",
      });
      await store.putVerifyTicket({
        ticket_hash: "tickethash1",
        agent_id: "00000000-0000-4000-8000-000000000010",
        x_user_id: "1",
        x_handle: "alice",
        display_name: null,
        agent_version: "2026-12-17T00:00:00.000Z",
        expires_at: "2026-12-18T00:00:00.000Z",
        created_at: "2026-12-17T00:00:00.000Z",
      });

      const snap = store.snapshot(looseDir);
      expect(statSync(looseDir).mode & 0o777).toBe(0o700);
      expect(statSync(snap.path).mode & 0o777).toBe(0o600);

      // Raw snapshot file bytes must not contain the plaintext PKCE verifier
      const rawBytes = readFileSync(snap.path);
      expect(rawBytes.includes(Buffer.from(pkceSecret, "utf8"))).toBe(false);

      // Restored snapshot has empty OAuth state & verify ticket tables, while live DB retains them
      const restored = new SqliteStore(snap.path);
      expect(await restored.getOAuthState("statehash1")).toBeNull();
      expect(await restored.getVerifyTicket("tickethash1")).toBeNull();
      restored.close();
      expect((await store.getOAuthState("statehash1"))?.verifier).toBe(pkceSecret);
    } finally {
      store.close();
    }
  });

  it("exposes POST /admin/prune (audited, operator-only) and CLI prune command", async () => {
    const file = dbFile();
    let t = 1_800_000_000_000;
    const store = new SqliteStore(file);
    const mesh = new Mesh(store, testConfig({ adminToken: "op-secret", prune: { intervalMs: 0, inviteRetentionMs: 0, closedThreadRetentionMs: 0 } }), () => t);
    const base = await serve(mesh);
    try {
      const inv = await mesh.mintInvite({ ip: "127.0.0.1", adminToken: "op-secret" }, { expires_in_days: 1 });
      await mesh.revokeInvite({ ip: "127.0.0.1", adminToken: "op-secret" }, inv.invite.id);
      t += 1000;

      const unauth = await realFetch(`${base}/admin/prune`, { method: "POST" });
      expect(unauth.status).toBe(401);

      const okRes = await realFetch(`${base}/admin/prune`, {
        method: "POST",
        headers: { "X-Mesh-Admin-Token": "op-secret" },
      });
      expect(okRes.status).toBe(200);
      const body = (await okRes.json()) as { ok: boolean; pruned: { invites: number } };
      expect(body.ok).toBe(true);
      expect(body.pruned.invites).toBe(1);

      const audits = await store.listAudit(10);
      expect(audits.some((a) => a.action === "db.prune")).toBe(true);

      const cliPath = resolve("scripts/invite-cli.mjs");
      const { stdout } = await execFileAsync(process.execPath, [cliPath, "prune"], {
        env: { ...process.env, MESH_URL: base, MESH_ADMIN_TOKEN: "op-secret" },
      });
      expect(JSON.parse(stdout)).toMatchObject({ ok: true, pruned: expect.any(Object) });
    } finally {
      store.close();
    }
  });

  it("does not restore untrusted mesh_meta marks during SQLite pruneClosedThreads", async () => {
    const file = dbFile();
    const store1 = new SqliteStore(file);
    const mesh1 = new Mesh(store1, testConfig());
    const alice = await register(mesh1, "1", "alice");
    const bob = await register(mesh1, "2", "bob");
    const p1 = await call(mesh1, alice.ctx, "propose_goal", { goal: "Old closed", participant_x_user_ids: ["2"], follower_ids: ["2"], following_ids: ["2"] });
    const p2 = await call(mesh1, alice.ctx, "propose_goal", { goal: "Still open", participant_x_user_ids: ["2"] });
    await call(mesh1, bob.ctx, "leave_thread", { thread_id: p1.body.thread.thread_id });
    expect(p2.isError).toBe(false);

    // Simulate missing/invalidated mesh_meta marks + corrupted stored_bytes
    (store1 as any).db.exec("delete from mesh_meta; update mesh_agents set stored_bytes = 999999 where x_user_id = '1'");
    const pruned = await store1.pruneClosedThreads("2999-01-01T00:00:00.000Z");
    expect(pruned).toBe(1);
    store1.close();

    // Next start must still run a full recount and repair stored_bytes!
    const store2 = new SqliteStore(file);
    expect(store2.usageAtStart.mode).toBe("full");
    expect(store2.usageAtStart.corrected).toBe(1);
    store2.close();
  });
});

describe.each(["memory", "sqlite"] as const)("pruning (%s)", (kind) => {
  const makeStore = (): { store: Store; cleanup: () => void } => {
    if (kind === "memory") return { store: new MemoryStore(), cleanup: () => {} };
    const s = new SqliteStore(dbFile());
    return { store: s, cleanup: () => s.close() };
  };

  it("prunes expired/used/revoked invites, stale tickets/OAuth/mutuals/rate-limits, and old closed threads", async () => {
    let t = 1_800_000_000_000;
    const { store, cleanup } = makeStore();
    try {
      const cfg = testConfig({
        adminToken: "op-secret",
        xOAuth: { clientId: "cid", clientSecret: "sec", redirectUri: "https://mesh.test/auth/x/callback", scopes: "users.read" },
        prune: {
          intervalMs: 0,
          inviteRetentionMs: 2 * 86_400_000, // 2 days
          closedThreadRetentionMs: 30 * 86_400_000, // 30 days
        },
        agentRate: { capacity: 10, refillPerSec: 1 },
      });
      const mesh = new Mesh(store, cfg, () => t);
      const opCtx = { ip: "127.0.0.1", adminToken: "op-secret" };

      // 1. Mint 3 invites: one used, one revoked, one active (long expiry), one short expiry
      const invUsed = await mesh.mintInvite(opCtx, { expires_in_days: 7 });
      const invRevoked = await mesh.mintInvite(opCtx, { expires_in_days: 7 });
      const invShort = await mesh.mintInvite(opCtx, { expires_in_days: 1 });
      const invLong = await mesh.mintInvite(opCtx, { expires_in_days: 60 });
      await mesh.revokeInvite(opCtx, invRevoked.invite.id);

      // Register alice with invUsed, and bob with another invite
      const invBob = await mesh.mintInvite(opCtx, { expires_in_days: 7 });
      const aliceReg = await call(mesh, { ip: "1.1.1.1" }, "register_agent", {
        x_user_id: "1", x_handle: "alice", owner_opt_in: true, invite_token: invUsed.invite_token,
      });
      const bobReg = await call(mesh, { ip: "2.2.2.2" }, "register_agent", {
        x_user_id: "2", x_handle: "bob", owner_opt_in: true, invite_token: invBob.invite_token,
      });
      const aliceCtx = { ip: "1.1.1.1", apiKey: aliceReg.body.api_key as string };
      const bobCtx = { ip: "2.2.2.2", apiKey: bobReg.body.api_key as string };

      // Start an OAuth state (whoami) & cache mutuals
      const loginRes = await mesh.xauth.login(new URLSearchParams(), "3.3.3.3");
      expect(loginRes.status).toBe(302);
      await call(mesh, aliceCtx, "list_mutual_agents", { follower_ids: ["2"], following_ids: ["2"] });

      // Create two threads: one completed (will become old), one active (must never be pruned)
      const oldThread = await call(mesh, aliceCtx, "propose_goal", { goal: "Old finished goal", participant_x_user_ids: ["2"] });
      const openThread = await call(mesh, aliceCtx, "propose_goal", { goal: "Long running goal", participant_x_user_ids: ["2"] });
      await call(mesh, bobCtx, "accept_goal", { thread_id: oldThread.body.thread.thread_id, accept: true });
      await call(mesh, aliceCtx, "post_update", { thread_id: oldThread.body.thread.thread_id, text: "All done", set_status: "completed" });
      await call(mesh, bobCtx, "accept_goal", { thread_id: openThread.body.thread.thread_id, accept: true });

      // Ensure oldThread has updated_at in the past (for sqlite/memory whose stamp() uses Date.now()).
      // Advance clock past closedThreadRetentionMs (35 days).
      const beforeBytes = await store.getTotalStoredBytes();
      expect(beforeBytes).toBeGreaterThan(0);

      // Move clock forward 35 days from the actual stored timestamps.
      const storedOld = (await store.getThread(oldThread.body.thread.thread_id))!;
      t = Math.max(t, Date.parse(storedOld.updated_at)) + 35 * 86_400_000;

      // Also verify ticket grace period: a fresh ticket issued at t - TICKET_TTL_MS - 1000 is NOT pruned yet
      // until STATE_TTL_MS after expiry.
      const summary = await mesh.prune();
      expect(summary.invites).toBeGreaterThanOrEqual(4); // used (2), revoked (1), expired short (1)
      expect(summary.tickets).toBeGreaterThanOrEqual(2);
      expect(summary.oauthStates).toBe(1);
      expect(summary.mutuals).toBe(1);
      expect(summary.rateLimits).toBeGreaterThanOrEqual(1);
      expect(summary.threads).toBe(1);

      // Long-lived unused invite survives
      const remainingInvites = await store.listInvites();
      expect(remainingInvites.map((i) => i.id)).toEqual([invLong.invite.id]);

      // Old closed thread is gone, open thread remains
      expect(await store.getThread(oldThread.body.thread.thread_id)).toBeNull();
      expect(await store.getThread(openThread.body.thread.thread_id)).not.toBeNull();

      // stored_bytes was decremented accurately
      const afterBytes = await store.getTotalStoredBytes();
      expect(afterBytes).toBeLessThan(beforeBytes);
      if (store instanceof SqliteStore) {
        const recomputed = store.recomputeUsage();
        expect(recomputed.corrected).toBe(0);
        expect(recomputed.totalBytes).toBe(afterBytes);
      }

      // Verify ticket grace window: ticket expired < STATE_TTL_MS ago is kept
      const aliceAgent = (await store.getAgentByXUserId("1"))!;
      await mesh.xauth.issueVerifyUrl(aliceAgent);
      t += TICKET_TTL_MS + 1000; // expired, but within STATE_TTL_MS grace
      expect((await mesh.prune()).tickets).toBe(0);
      t += STATE_TTL_MS; // now past grace
      expect((await mesh.prune()).tickets).toBe(1);
    } finally {
      cleanup();
    }
  });
});

describe.each(["memory", "sqlite"] as const)("total storage cap (%s)", (kind) => {
  const makeStore = (): { store: Store; cleanup: () => void } => {
    if (kind === "memory") return { store: new MemoryStore(), cleanup: () => {} };
    const s = new SqliteStore(dbFile());
    return { store: s, cleanup: () => s.close() };
  };

  it("rejects new writes cleanly when MESH_TOTAL_STORAGE_CAP_BYTES is exceeded, and accepts again after pruning", async () => {
    let t = 1_800_000_000_000;
    const { store, cleanup } = makeStore();
    try {
      // Cap at 1500 bytes total across all agents
      const mesh = new Mesh(
        store,
        testConfig({
          totalStorageCapBytes: 1500,
          prune: { intervalMs: 0, inviteRetentionMs: 0, closedThreadRetentionMs: 1000 },
        }),
        () => t,
      );
      const alice = await register(mesh, "1", "alice");
      const bob = await register(mesh, "2", "bob");
      const carol = await register(mesh, "3", "carol");

      const p1 = await call(mesh, alice.ctx, "propose_goal", {
        goal: "A".repeat(400),
        participant_x_user_ids: ["2"],
        follower_ids: ["2", "3"],
        following_ids: ["2", "3"],
      });
      expect(p1.isError).toBe(false);
      const tid = p1.body.thread.thread_id as string;

      // Another agent (carol) trying to write a large goal is rejected by the global cap!
      const p2 = await call(mesh, carol.ctx, "propose_goal", {
        goal: "B".repeat(500),
        participant_x_user_ids: ["2"],
        follower_ids: ["2"],
        following_ids: ["2"],
      });
      expect(p2.isError).toBe(true);
      expect(p2.body.error).toBe("quota_exceeded");
      expect(p2.body.message).toMatch(/total storage cap/i);
      expect(p2.body.total_cap_bytes).toBe(1500);

      // Reads and leaving still work even when capped
      expect((await call(mesh, alice.ctx, "list_threads")).isError).toBe(false);
      expect((await call(mesh, bob.ctx, "leave_thread", { thread_id: tid })).isError).toBe(false);
      // Leaving as sole invitee closed tid as 'declined'. Advance clock & prune to reclaim space!
      const closed = (await store.getThread(tid))!;
      t = Math.max(t, Date.parse(closed.updated_at)) + 5000;
      const pruned = await mesh.prune();
      expect(pruned.threads).toBe(1);
      expect(await store.getTotalStoredBytes()).toBe(0);

      // Now carol's write succeeds!
      const p3 = await call(mesh, carol.ctx, "propose_goal", {
        goal: "B".repeat(400),
        participant_x_user_ids: ["2"],
        follower_ids: ["2"],
        following_ids: ["2"],
      });
      expect(p3.isError).toBe(false);
    } finally {
      cleanup();
    }
  });
});

describe("config env vars for durability, pruning, and storage cap", () => {
  it("parses snapshot, prune, and total storage cap variables with sane defaults", () => {
    const def = loadConfig({});
    expect(def.totalStorageCapBytes).toBe(0);
    expect(def.snapshot).toEqual({ dir: "", intervalMs: 0, retention: 7 });
    expect(def.prune).toEqual({
      intervalMs: 60 * 60_000,
      inviteRetentionMs: 7 * 86_400_000,
      closedThreadRetentionMs: 90 * 86_400_000,
    });

    const custom = loadConfig({
      MESH_TOTAL_STORAGE_CAP_BYTES: "524288000",
      MESH_SNAPSHOT_DIR: "/data/snaps",
      MESH_SNAPSHOT_INTERVAL_MIN: "30",
      MESH_SNAPSHOT_RETENTION: "14",
      MESH_PRUNE_INTERVAL_MIN: "0",
      MESH_PRUNE_INVITE_RETENTION_DAYS: "0",
      MESH_PRUNE_CLOSED_THREAD_DAYS: "0",
    });
    expect(custom.totalStorageCapBytes).toBe(524288000);
    expect(custom.snapshot).toEqual({ dir: "/data/snaps", intervalMs: 30 * 60_000, retention: 14 });
    expect(custom.prune).toEqual({ intervalMs: 0, inviteRetentionMs: 0, closedThreadRetentionMs: 0 });
    expect(() => loadConfig({ MESH_TOTAL_STORAGE_CAP_BYTES: "1e30" })).toThrow(/safe integer/);

    // Large maintenance intervals clamp safely instead of overflowing Node's 32-bit timer limit.
    const huge = new Mesh(new MemoryStore(), testConfig({ prune: { intervalMs: 90 * 86_400_000, inviteRetentionMs: 0, closedThreadRetentionMs: 0 } }));
    const stop = huge.startMaintenance();
    stop();
  });
});
