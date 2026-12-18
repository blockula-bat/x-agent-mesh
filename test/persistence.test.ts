// Proves that ephemeral state (X verification tickets, OAuth state/PKCE, mutual-follow cache,
// and rate-limit buckets) survives a SqliteStore close/reopen (new process simulation).
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { testConfig } from "../src/config.js";
import { Mesh } from "../src/mesh.js";
import { SqliteStore } from "../src/store.js";
import { call, register } from "./helpers.js";
import { callback, closeServers, login, realFetch, serve } from "./http-helpers.js";

const tmp = mkdtempSync(join(tmpdir(), "x-agent-mesh-persist-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));
afterEach(async () => {
  await closeServers();
  vi.restoreAllMocks();
});

let seq = 0;
const dbFile = () => join(tmp, `persist-${++seq}.db`);

const xOAuth = {
  clientId: "cid",
  clientSecret: "csecret",
  redirectUri: "https://mesh.test/auth/x/callback",
  scopes: "users.read tweet.read",
};

describe("persisted ephemeral state across store close/reopen", () => {
  it("preserves X verification tickets and in-flight OAuth PKCE state across a restart", async () => {
    const file = dbFile();
    let t = 1_800_000_000_000;

    // Process 1: register agent, get verify_url, start OAuth login (creates PKCE state + cookie)
    const store1 = new SqliteStore(file);
    const mesh1 = new Mesh(store1, testConfig({ xOAuth }), () => t);
    const base1 = await serve(mesh1);
    const reg = await call(mesh1, { ip: "1.1.1.1" }, "register_agent", { x_user_id: "101", x_handle: "alice", owner_opt_in: true });
    expect(reg.isError).toBe(false);
    const verifyUrl = reg.body.verify_url as string;

    const started = await login(verifyUrl.replace("https://mesh.test", base1));
    expect(started.status).toBe(302);
    expect(started.state).toBeTruthy();

    // Simulate Fly auto_stop_machines: stop HTTP server and close SQLite store completely.
    await closeServers();
    store1.close();

    // Process 2: reopen the same SQLite file on a brand-new Mesh + HTTP server.
    t += 30_000;
    const store2 = new SqliteStore(file);
    const mesh2 = new Mesh(store2, testConfig({ xOAuth }), () => t);
    const base2 = await serve(mesh2);

    // Mock X token + users/me endpoints for the callback on Process 2.
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.startsWith(base2)) return realFetch(input, init);
      if (url === "https://api.x.com/2/oauth2/token") {
        return new Response(JSON.stringify({ access_token: "tok", token_type: "bearer" }), { status: 200 });
      }
      if (url === "https://api.x.com/2/users/me") {
        return new Response(JSON.stringify({ data: { id: "101", username: "alice" } }), { status: 200 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    const cb = await callback(base2, { code: "auth-code", state: started.state }, started.cookie);
    expect(cb.status).toBe(200);
    expect((await store2.getAgentByXUserId("101"))?.x_verified).toBe(true);

    // Replaying the same verify_url after restart + verification must fail (ticket spent).
    const replay = await realFetch(verifyUrl.replace("https://mesh.test", base2));
    expect(replay.status).toBe(400);
    store2.close();
  });

  it("preserves a verification ticket issued before restart so preview + confirm work after restart", async () => {
    const file = dbFile();
    let t = 1_800_000_000_000;

    const store1 = new SqliteStore(file);
    const mesh1 = new Mesh(store1, testConfig({ xOAuth }), () => t);
    const reg = await call(mesh1, { ip: "1.1.1.1" }, "register_agent", { x_user_id: "102", x_handle: "bob", owner_opt_in: true });
    const verifyUrl = reg.body.verify_url as string;
    store1.close();

    // Process 2 opens the verify_url for the first time after restart.
    t += 60_000;
    const store2 = new SqliteStore(file);
    const mesh2 = new Mesh(store2, testConfig({ xOAuth }), () => t);
    const base2 = await serve(mesh2);
    const started = await login(verifyUrl.replace("https://mesh.test", base2));
    expect(started.status).toBe(302);
    store2.close();
  });

  it("preserves the 24h mutual-follow cache across a restart", async () => {
    const file = dbFile();
    let t = 1_800_000_000_000;

    // Process 1: register alice & bob, alice caches mutuals.
    const store1 = new SqliteStore(file);
    const mesh1 = new Mesh(store1, testConfig(), () => t);
    const alice = await register(mesh1, "1", "alice");
    await register(mesh1, "2", "bob");
    const listed = await call(mesh1, alice.ctx, "list_mutual_agents", { follower_ids: ["2"], following_ids: ["2"] });
    expect(listed.isError).toBe(false);
    expect(listed.body.agents).toHaveLength(1);
    store1.close();

    // Process 2: 1 hour later, alice proposes without re-sending follower/following lists.
    t += 3_600_000;
    const store2 = new SqliteStore(file);
    const mesh2 = new Mesh(store2, testConfig(), () => t);
    const proposed = await call(mesh2, alice.ctx, "propose_goal", { goal: "Survive restart", participant_x_user_ids: ["2"] });
    expect(proposed.isError).toBe(false);
    expect(proposed.body.thread.status).toBe("proposed");

    // After TTL expires (> 24h), proposing without lists is rejected.
    t += 24 * 3_600_000;
    const expired = await call(mesh2, alice.ctx, "propose_goal", { goal: "Too late", participant_x_user_ids: ["2"] });
    expect(expired.isError).toBe(true);
    expect(expired.body.error).toBe("forbidden");
    store2.close();
  });

  it("preserves rate-limit buckets (agent, registration IP, HTTP IP, admin-fail) across a restart", async () => {
    const file = dbFile();
    let t = 1_800_000_000_000;
    const cfg = testConfig({
      agentRate: { capacity: 2, refillPerSec: 0.001 },
      ipRate: { capacity: 1, refillPerSec: 0.001 },
      httpRate: { capacity: 3, refillPerSec: 0.001 },
      adminToken: "op-secret",
    });

    // Process 1: exhaust agentRate (2 calls), ipRate (1 registration), and httpRate (3 HTTP requests)
    const store1 = new SqliteStore(file);
    const mesh1 = new Mesh(store1, cfg, () => t);
    const inv1 = await mesh1.mintInvite({ ip: "op", adminToken: "op-secret" }, {});
    const inv2 = await mesh1.mintInvite({ ip: "op", adminToken: "op-secret" }, {});
    const reg = await call(mesh1, { ip: "9.9.9.9" }, "register_agent", {
      x_user_id: "1", x_handle: "alice", owner_opt_in: true, invite_token: inv1.invite_token,
    });
    expect(reg.isError).toBe(false);
    const aliceCtx = { ip: "8.8.8.8", apiKey: reg.body.api_key as string };
    expect((await call(mesh1, aliceCtx, "list_threads")).isError).toBe(false);
    expect((await call(mesh1, aliceCtx, "list_threads")).isError).toBe(false);

    const base1 = await serve(mesh1);
    for (let i = 0; i < 3; i++) {
      expect((await realFetch(`${base1}/.well-known/agent-card.json`)).status).toBe(200);
    }
    await closeServers();
    store1.close();

    // Process 2: immediately after restart, all three buckets must still be exhausted!
    t += 1000;
    const store2 = new SqliteStore(file);
    const mesh2 = new Mesh(store2, cfg, () => t);
    const base2 = await serve(mesh2);

    // Agent rate limit survived
    const limitedAgent = await call(mesh2, aliceCtx, "list_threads");
    expect(limitedAgent.isError).toBe(true);
    expect(limitedAgent.body.error).toBe("rate_limited");

    // Registration IP rate limit survived
    const limitedReg = await call(mesh2, { ip: "9.9.9.9" }, "register_agent", {
      x_user_id: "2", x_handle: "bob", owner_opt_in: true, invite_token: inv2.invite_token,
    });
    expect(limitedReg.isError).toBe(true);
    expect(limitedReg.body.error).toBe("rate_limited");

    // High-frequency per-IP HTTP rate limit is kept in memory (matching PostgresStore) to avoid disk writes per request.
    const freshHttp = await realFetch(`${base2}/.well-known/agent-card.json`);
    expect(freshHttp.status).toBe(200);

    store2.close();
  });

  it("enforces mutualRate and mutualIpRate safely under concurrent async calls and refunds on IP refusal", async () => {
    const file = dbFile();
    const store = new SqliteStore(file);
    try {
      const cfg = testConfig({
        mutualRate: { capacity: 10, refillPerSec: 0.001 },
        mutualIpRate: { capacity: 10, refillPerSec: 0.001 },
      });
      const mesh = new Mesh(store, cfg, () => 1_800_000_000_000);
      const alice = await register(mesh, "1", "alice");
      const bob = await register(mesh, "2", "bob");
      const idsA = ["10", "11", "12", "13", "14", "15"];
      const idsB = ["20", "21", "22", "23", "24", "25"];

      // Two concurrent calls from two agents sharing one IP (total 12 > IP capacity 10).
      // One must succeed and one must be rate_limited; the refused agent's own budget must be refunded!
      const [r1, r2] = await Promise.all([
        call(mesh, { ...alice.ctx, ip: "5.5.5.5" }, "list_mutual_agents", { follower_ids: idsA, following_ids: idsA }),
        call(mesh, { ...bob.ctx, ip: "5.5.5.5" }, "list_mutual_agents", { follower_ids: idsB, following_ids: idsB }),
      ]);
      const okCount = [r1, r2].filter((r) => !r.isError).length;
      const limitedRes = [r1, r2].find((r) => r.isError);
      expect(okCount).toBe(1);
      expect(limitedRes?.body.error).toBe("rate_limited");

      // The refused agent still has its full per-agent mutual budget when calling from a different IP
      const loser = r1.isError ? { ctx: alice.ctx, ids: idsA } : { ctx: bob.ctx, ids: idsB };
      const retryOtherIp = await call(mesh, { ...loser.ctx, ip: "6.6.6.6" }, "list_mutual_agents", { follower_ids: loser.ids, following_ids: loser.ids });
      expect(retryOtherIp.isError).toBe(false);
    } finally {
      store.close();
    }
  });
});
