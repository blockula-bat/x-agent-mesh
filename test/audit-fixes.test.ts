import { mkdtempSync, rmSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it, vi } from "vitest";
import { handleA2A, RPC } from "../src/a2a.js";
import { loadConfig, safeErrorMeta, testConfig } from "../src/config.js";
import { createHttpServer } from "../src/http.js";
import { Mesh } from "../src/mesh.js";
import { MemoryStore, SqliteStore } from "../src/store.js";
import { resolveWebhookTarget, signWebhookPayload, WebhookDispatcher } from "../src/webhook.js";
import { call, newMesh, register } from "./helpers.js";

async function linkMutuals(mesh: Mesh, caller: { ctx: { ip: string; apiKey?: string } }, ids: string[]) {
  await call(mesh, caller.ctx, "list_mutual_agents", { follower_ids: ids, following_ids: ids });
}
import { createPGliteHarness } from "./pglite-harness.js";

const ENC_KEY = "a".repeat(48);
const ADMIN_TOKEN = "b".repeat(48);
const publicLookup = async () => [{ address: "93.184.216.34", family: 4 }];

describe("audit security & optimization fixes", () => {
  const dirs: string[] = [];
  const servers: Array<() => Promise<void>> = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    for (const close of servers.splice(0)) await close();
    for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  });

  it("encrypts webhook_secret at rest with AES-256-GCM, decrypts in notifyThread, and scrubs in SQLite snapshots", async () => {
    const dir = mkdtempSync(join(tmpdir(), "xam-audit-wh-"));
    dirs.push(dir);
    const dbPath = join(dir, "mesh.db");
    const snapDir = join(dir, "snaps");
    const store = new SqliteStore(dbPath);
    const delivered: Array<{ headers: Record<string, string>; body: string }> = [];
    const mesh = new Mesh(
      store,
      testConfig({ xOAuth: { ...testConfig().xOAuth, tokenEncryptionKey: ENC_KEY } }),
      Date.now,
      {
        lookup: publicLookup,
        fetch: (async (_url, init) => {
          delivered.push({ headers: init?.headers as Record<string, string>, body: String(init?.body ?? "") });
          return new Response(null, { status: 200 });
        }) as typeof fetch,
      },
    );
    try {
      const alice = await register(mesh, "1", "alice");
      const bob = await register(mesh, "2", "bob");
      await linkMutuals(mesh, alice, ["2"]);

      const wh = await call(mesh, bob.ctx, "set_webhook", { url: "https://hooks.example.com/bob" });
      expect(wh.isError).toBe(false);
      const plainSecret = wh.body.webhook_secret as string;
      expect(plainSecret).toMatch(/^whsec_/);

      // Stored value in DB must be encrypted v1:... ciphertext, never plaintext.
      const row = await store.getAgentByXUserId("2");
      expect(row?.webhook_secret).toMatch(/^v1:/);
      expect(row?.webhook_secret).not.toBe(plainSecret);
      expect(row?.webhook_secret).not.toContain(plainSecret);

      // Propose triggers notifyThread -> decrypts secret and produces valid HMAC-SHA256 signature.
      await call(mesh, alice.ctx, "propose_goal", { goal: "Ship audit fixes", participant_x_user_ids: ["2"] });
      await mesh.webhooks.flush();
      expect(delivered).toHaveLength(1);
      const sig = delivered[0]!.headers["X-Mesh-Signature"];
      const ts = delivered[0]!.headers["X-Mesh-Timestamp"]!;
      expect(sig).toBe(signWebhookPayload(plainSecret, ts, delivered[0]!.body));

      // Snapshot must scrub webhook_secret to null.
      const snap = store.snapshot(snapDir, 3, Date.now());
      const snapDb = new DatabaseSync(join(snapDir, snap.filename));
      try {
        const snapRow = snapDb.prepare("select webhook_secret from mesh_agents where x_user_id = ?").get("2") as { webhook_secret: string | null };
        expect(snapRow.webhook_secret).toBeNull();
      } finally {
        snapDb.close();
      }
    } finally {
      store.close();
    }
  });

  it("skips webhook delivery if encrypted webhook_secret cannot be decrypted (never signs with ciphertext)", async () => {
    const store = new MemoryStore();
    const meshEnc = new Mesh(
      store,
      testConfig({ xOAuth: { ...testConfig().xOAuth, tokenEncryptionKey: ENC_KEY } }),
      Date.now,
      { lookup: publicLookup },
    );
    const alice = await register(meshEnc, "1", "alice");
    const bob = await register(meshEnc, "2", "bob");
    await linkMutuals(meshEnc, alice, ["2"]);
    await call(meshEnc, bob.ctx, "set_webhook", { url: "https://hooks.example.com/bob" });

    // Re-open with a different encryption key: decryption fails, delivery must be skipped.
    const delivered: unknown[] = [];
    const meshWrongKey = new Mesh(
      store,
      testConfig({ xOAuth: { ...testConfig().xOAuth, tokenEncryptionKey: "z".repeat(48) } }),
      Date.now,
      {
        lookup: publicLookup,
        fetch: (async () => {
          delivered.push(1);
          return new Response(null, { status: 200 });
        }) as typeof fetch,
      },
    );
    await call(meshWrongKey, alice.ctx, "propose_goal", { goal: "Should not sign with ciphertext", participant_x_user_ids: ["2"] });
    await meshWrongKey.webhooks.flush();
    expect(delivered).toHaveLength(0);
  });

  it("clears webhook_url and webhook_secret on operator revoke-key", async () => {
    const delivered: unknown[] = [];
    const store = new MemoryStore();
    const mesh = new Mesh(store, testConfig({ adminToken: ADMIN_TOKEN }), Date.now, {
      lookup: publicLookup,
      fetch: (async () => {
        delivered.push(1);
        return new Response(null, { status: 200 });
      }) as typeof fetch,
    });
    const opCtx = { ip: "127.0.0.1", adminToken: ADMIN_TOKEN };
    const inv1 = await mesh.mintInvite(opCtx, {});
    const inv2 = await mesh.mintInvite(opCtx, {});
    const alice = await call(mesh, { ip: "1.1.1.1" }, "register_agent", { x_user_id: "1", x_handle: "alice", owner_opt_in: true, invite_token: inv1.invite_token });
    const bob = await call(mesh, { ip: "2.2.2.2" }, "register_agent", { x_user_id: "2", x_handle: "bob", owner_opt_in: true, invite_token: inv2.invite_token });
    const aliceCtx = { ip: "1.1.1.1", apiKey: alice.body.api_key as string };
    const bobCtx = { ip: "2.2.2.2", apiKey: bob.body.api_key as string };

    await call(mesh, bobCtx, "set_webhook", { url: "https://hooks.example.com/bob" });
    expect((await store.getAgentByXUserId("2"))?.webhook_url).toBe("https://hooks.example.com/bob");

    await mesh.manageAgent(opCtx, "2", "revoke-key", {});
    const after = await store.getAgentByXUserId("2");
    expect(after?.api_key_hash).toBeNull();
    expect(after?.webhook_url).toBeNull();
    expect(after?.webhook_secret).toBeNull();

    await call(mesh, aliceCtx, "propose_goal", { goal: "After revoke", participant_x_user_ids: ["2"], follower_ids: ["2"], following_ids: ["2"] });
    await mesh.webhooks.flush();
    expect(delivered).toHaveLength(0);
  });

  it("enforces bounded DNS lookup timeout and per-agent in-flight cap on webhooks", async () => {
    const hangingLookup = () => new Promise<Array<{ address: string; family?: number }>>(() => {});
    const start = Date.now();
    await expect(resolveWebhookTarget("https://slow-dns.example.com/hook", hangingLookup, 60)).rejects.toThrow(/could not be resolved/);
    expect(Date.now() - start).toBeLessThan(500);

    // Per-agent in-flight cap: agent A capped at 2, while agent B still gets delivered.
    const releases: Array<() => void> = [];
    const seen: string[] = [];
    const dispatcher = new WebhookDispatcher({
      lookup: publicLookup,
      maxInflightPerAgent: 2,
      fetch: (async (url) => {
        seen.push(String(url));
        await new Promise<void>((r) => releases.push(r));
        return new Response(null, { status: 200 });
      }) as typeof fetch,
    });
    const payload = {
      event: "message.created" as const,
      timestamp: new Date().toISOString(),
      thread_id: "00000000-0000-4000-8000-000000000001",
      status: "active" as const,
      actor_x_user_id: "99",
    };
    dispatcher.enqueue({ url: "https://hooks.example.com/a", secret: "whsec_a", agentKey: "agent-a" }, payload);
    dispatcher.enqueue({ url: "https://hooks.example.com/a", secret: "whsec_a", agentKey: "agent-a" }, payload);
    dispatcher.enqueue({ url: "https://hooks.example.com/a", secret: "whsec_a", agentKey: "agent-a" }, payload); // dropped
    dispatcher.enqueue({ url: "https://hooks.example.com/b", secret: "whsec_b", agentKey: "agent-b" }, payload); // allowed

    // Wait a tick for lookup + fetch to start.
    await new Promise((r) => setTimeout(r, 20));
    expect(seen.filter((u) => u.endsWith("/a"))).toHaveLength(2);
    expect(seen.filter((u) => u.endsWith("/b"))).toHaveLength(1);

    for (const r of releases) r();
    await dispatcher.flush();

    // After flush, agent-a can enqueue again.
    dispatcher.enqueue({ url: "https://hooks.example.com/a", secret: "whsec_a", agentKey: "agent-a" }, payload);
    await new Promise((r) => setTimeout(r, 20));
    for (const r of releases) r();
    await dispatcher.flush();
    expect(seen.filter((u) => u.endsWith("/a"))).toHaveLength(3);
  });

  it("caps A2A JSON-RPC id string length to 128 and rejects non-initiator cancel on multi-party threads", async () => {
    const mesh = newMesh();
    const alice = await register(mesh, "1", "alice");
    const bob = await register(mesh, "2", "bob");
    const carol = await register(mesh, "3", "carol");
    await linkMutuals(mesh, alice, ["2", "3"]);

    const okId = "x".repeat(128);
    const resOk = await handleA2A(mesh, alice.ctx, JSON.stringify({ jsonrpc: "2.0", id: okId, method: "tasks/list", params: {} }));
    expect((resOk.body as { id: unknown }).id).toBe(okId);

    const tooLongId = "x".repeat(129);
    const resBad = await handleA2A(mesh, alice.ctx, JSON.stringify({ jsonrpc: "2.0", id: tooLongId, method: "tasks/list", params: {} }));
    expect((resBad.body as { id: unknown; error?: { code: number } })).toMatchObject({
      id: null,
      error: { code: RPC.invalidRequest },
    });

    // Multi-party thread: neither bob nor carol can cancel via A2A tasks/cancel; only initiator alice can.
    const prop = await call(mesh, alice.ctx, "propose_goal", { goal: "3-way", participant_x_user_ids: ["2", "3"] });
    const tid = prop.body.thread.thread_id as string;
    const bobCancel = await handleA2A(mesh, bob.ctx, JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tasks/cancel", params: { id: tid } }));
    expect((bobCancel.body as { error?: { code: number } }).error?.code).toBe(RPC.forbidden);
    const carolCancel = await handleA2A(mesh, carol.ctx, JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tasks/cancel", params: { id: tid } }));
    expect((carolCancel.body as { error?: { code: number } }).error?.code).toBe(RPC.forbidden);
    const aliceCancel = await handleA2A(mesh, alice.ctx, JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tasks/cancel", params: { id: tid } }));
    expect((aliceCancel.body as { result?: { status: { state: string } } }).result?.status.state).toBe("canceled");
  });

  it("sets Cache-Control: no-store and X-Content-Type-Options: nosniff on POST /mcp", async () => {
    const mesh = newMesh();
    const server = createHttpServer(mesh);
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    servers.push(() => new Promise<void>((r) => { server.closeAllConnections(); server.close(() => r()); }));
    const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;

    const res = await fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
    });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("applies SQLite synchronous=NORMAL, in-memory high-frequency rate limits, eviction indexes, and drops redundant indexes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "xam-audit-sqlite-"));
    dirs.push(dir);
    const dbPath = join(dir, "mesh.db");
    const store = new SqliteStore(dbPath);
    try {
      const checkDb = new DatabaseSync(dbPath);
      try {
        // Check indexes exist / redundant dropped
        const idxNames = (checkDb.prepare("select name from sqlite_master where type = 'index'").all() as Array<{ name: string }>).map((r) => r.name);
        expect(idxNames).toContain("mesh_mutual_cache_updated_idx");
        expect(idxNames).toContain("mesh_live_mutuals_checked_idx");
        expect(idxNames).not.toContain("mesh_threads_updated_idx");
        expect(idxNames).not.toContain("mesh_messages_thread_idx");
      } finally {
        checkDb.close();
      }

      // High-frequency scopes stay in memory; security scopes persist in SQLite.
      const now = Date.now();
      for (const scope of ["health", "http", "card", "invite_page"]) {
        await store.rate({ scope, key: "1.2.3.4", capacity: 10, refillPerSec: 1, cost: 1 }, now, "take");
      }
      await store.rate({ scope: "agent", key: "a1", capacity: 10, refillPerSec: 1, cost: 1 }, now, "take");

      const inspectDb = new DatabaseSync(dbPath);
      try {
        const scopes = (inspectDb.prepare("select distinct scope from mesh_rate_limits").all() as Array<{ scope: string }>).map((r) => r.scope);
        expect(scopes).toEqual(["agent"]);
      } finally {
        inspectDb.close();
      }

      // getInviteById and getMutualCaches on SqliteStore
      const inv = await store.insertInvite({
        token_hash: "h1",
        x_user_id: null,
        x_handle: null,
        note: null,
        expires_at: "2099-01-01T00:00:00.000Z",
      });
      expect((await store.getInviteById(inv.id))?.id).toBe(inv.id);
      expect(await store.getInviteById("00000000-0000-4000-8000-000000000000")).toBeNull();

      await store.putMutualCache({ x_user_id: "10", agent_id: "a10", ids: ["20"], updated_at: "2026-12-18T00:00:00.000Z", expires_at: "2099-01-01T00:00:00.000Z" });
      await store.putMutualCache({ x_user_id: "20", agent_id: "a20", ids: ["10"], updated_at: "2026-12-18T00:00:00.000Z", expires_at: "2099-01-01T00:00:00.000Z" });
      const batch = await store.getMutualCaches(["10", "20", "30"]);
      expect(batch.size).toBe(2);
      expect(batch.get("10")?.ids).toEqual(["20"]);
      expect(batch.get("20")?.ids).toEqual(["10"]);
    } finally {
      store.close();
    }
  });

  it("supports getInviteById, getMutualCaches, rowCount prunes, and 0004 indexes on PostgresStore (PGlite)", async () => {
    const h = await createPGliteHarness();
    try {
      const idxRes = await h.executor.query("select indexname from pg_indexes where schemaname = 'public'");
      const idxNames = idxRes.rows.map((r) => String(r.indexname));
      expect(idxNames).toContain("mesh_mutual_cache_updated_idx");
      expect(idxNames).toContain("mesh_live_mutuals_checked_idx");
      expect(idxNames).not.toContain("mesh_threads_updated_idx");
      expect(idxNames).not.toContain("mesh_messages_thread_idx");

      const inv = await h.store.insertInvite({
        token_hash: "pg_h1",
        x_user_id: null,
        x_handle: null,
        note: null,
        expires_at: "2020-01-01T00:00:00.000Z",
      });
      expect((await h.store.getInviteById(inv.id))?.id).toBe(inv.id);
      expect(await h.store.getInviteById("not-a-uuid")).toBeNull();
      expect(await h.store.pruneInvites("2025-01-01T00:00:00.000Z")).toBe(1);

      await h.store.putMutualCache({ x_user_id: "10", agent_id: "00000000-0000-4000-8000-000000000010", ids: ["20"], updated_at: "2020-01-01T00:00:00.000Z", expires_at: "2020-01-02T00:00:00.000Z" });
      await h.store.putMutualCache({ x_user_id: "20", agent_id: "00000000-0000-4000-8000-000000000020", ids: ["10"], updated_at: "2020-01-01T00:00:00.000Z", expires_at: "2020-01-02T00:00:00.000Z" });
      const batch = await h.store.getMutualCaches(["10", "20", "99"]);
      expect(batch.size).toBe(2);
      expect(await h.store.pruneMutualCache("2025-01-01T00:00:00.000Z")).toBe(2);

      await h.store.putLiveMutual({ user_a: "10", user_b: "20", is_mutual: true, checked_at: "2020-01-01T00:00:00.000Z", expires_at: "2020-01-02T00:00:00.000Z" });
      expect(await h.store.pruneLiveMutuals("2025-01-01T00:00:00.000Z")).toBe(1);

      await h.store.rate({ scope: "agent", key: "k1", capacity: 5, refillPerSec: 1, cost: 1 }, 1000, "take");
      expect(await h.store.pruneRateLimits(Number.MAX_SAFE_INTEGER)).toBeGreaterThanOrEqual(1);
    } finally {
      await h.close();
    }
  });

  it("safeErrorMeta logs only name and code, never message or secrets", () => {
    const err = Object.assign(new Error("secret=xam_super_secret"), { code: "ECONNRESET" });
    const meta = safeErrorMeta(err);
    expect(meta).toBe("Error (code=ECONNRESET)");
    expect(meta).not.toContain("xam_super_secret");
    expect(safeErrorMeta(new TypeError("sensitive"))).toBe("TypeError");
    expect(safeErrorMeta("raw secret string")).toBe("string");
  });

  it("cancels unconsumed fetch response bodies on non-2xx X API responses", async () => {
    const cancelSpy = vi.fn(async () => {});
    const origFetch = globalThis.fetch;
    vi.stubGlobal("fetch", async () => ({
      ok: false,
      status: 500,
      headers: new Headers(),
      body: { cancel: cancelSpy },
    }) as unknown as Response);
    try {
      const mesh = newMesh({
        xOAuth: {
          clientId: "cid",
          clientSecret: "csec",
          redirectUri: "https://mesh.test/auth/x/callback",
          scopes: "users.read tweet.read follows.read",
          tokenEncryptionKey: ENC_KEY,
        },
      });
      const alice = await register(mesh, "1", "alice");
      const enc = mesh.xauth.encryptToken("tok-123", "1")!;
      await mesh.store.updateAgent("1", {
        x_verified: true,
        x_oauth_token_enc: enc,
        x_oauth_scopes: "users.read follows.read",
        x_oauth_expires_at: "2099-01-01T00:00:00.000Z",
      });
      const freshAlice = (await mesh.store.getAgentByXUserId("1"))!;
      const res = await mesh.xauth.checkMutualFollow(freshAlice, "2");
      expect(res).toEqual({ status: "fallback", reason: "upstream_error" });
      expect(cancelSpy).toHaveBeenCalledTimes(1);
    } finally {
      vi.stubGlobal("fetch", origFetch);
    }
  });
});
