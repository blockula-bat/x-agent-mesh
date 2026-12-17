// The mesh's rules, shared by the MCP tools (mcp.ts) and the A2A endpoint (a2a.ts).
// Nothing in here posts to X, sends a DM or moves money: the server only stores coordination
// state and hands text back to the calling agent, whose owner decides what happens next.
import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { LIMITS, type MeshConfig } from "./config.js";
import { RateLimiter } from "./ratelimit.js";
import { messageBytes, StoreError, threadBytes, threadState, type Agent, type AgentPatch, type Invite, type MessageKind, type NewAuditEntry, type NewThread, type Store, type StoredMessage, type Thread, type ThreadPatch, type ThreadStatus } from "./store.js";
import { clean, cleanData } from "./untrusted.js";
import { UNVERIFIED_NOTE, XAuth } from "./xauth.js";

export type MeshErrorCode = "unauthorized" | "forbidden" | "not_found" | "invalid" | "conflict" | "rate_limited" | "quota_exceeded";

export class MeshError extends Error {
  constructor(
    public code: MeshErrorCode,
    message: string,
    public retryAfterSeconds?: number,
    /** Extra fields for the caller, shown next to the message (numbers only: never text from another agent). */
    public details?: Record<string, number>,
  ) {
    super(message);
  }
}

/** Who is calling: the bearer key (HTTP) or MESH_AGENT_KEY (stdio), and where from. */
export interface CallContext {
  apiKey?: string;
  ip: string;
  /** Operator authentication for /admin only. */
  adminToken?: string;
}

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const sameHash = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
/** Constant-time comparison of two secrets of any length: both are hashed first, so the lengths always match. */
const sameSecret = (a: string, b: string) => timingSafeEqual(createHash("sha256").update(a).digest(), createHash("sha256").update(b).digest());

export const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const OPEN: ThreadStatus[] = ["active", "input_required"];
const TERMINAL: ThreadStatus[] = ["completed", "declined", "canceled"];
const NO_THREAD = "No such thread, or you are not a participant in it.";
const MAX_MUTUAL_SETS = 5000;
/** Stands in for a thread id that does not exist yet, when measuring a message. */
const NIL_UUID = "00000000-0000-0000-0000-000000000000";
/** What a stored row costs besides its text: ids, timestamps, the A2A envelope. */
const WRITE_OVERHEAD_BYTES = 512;

export interface RegisterInput {
  x_user_id: string;
  x_handle: string;
  agent_card_url?: string;
  display_name?: string;
}

/** Only inviteToken authorizes registration. The obsolete argument gets a generic refusal. */
export interface RegisterAuth {
  adminToken?: string;
  inviteToken?: string;
}

export interface MintInviteInput {
  x_user_id?: string;
  x_handle?: string;
  note?: string;
  /** Default 7. */
  expires_in_days?: number;
}

export const INVITE_DEFAULT_DAYS = 7;
export const INVITE_MAX_DAYS = 90;
/**
 * An unverified registration younger than this keeps its x_user_id and handle, so its owner has
 * time to finish Sign in with X. After it, a new registration may take them over.
 */
export const UNVERIFIED_HOLD_MS = 24 * 3_600_000;

export type InviteStatus = "unused" | "used" | "revoked" | "expired";


type Delivery = { thread: Thread; message: StoredMessage };

export interface PostInput {
  text: string;
  data?: Record<string, unknown>;
  needsHuman?: boolean;
  /** 'active' resumes an input_required thread; 'completed' closes the thread. */
  setStatus?: "active" | "completed";
  kind?: MessageKind;
  role?: "agent" | "user";
  messageId?: string;
}

function participates(t: Thread, id: string) {
  return t.participants.includes(id) && !t.declined_by.includes(id) && !t.left_by.includes(id);
}

function participation(t: Thread, id: string, decision: "accept" | "decline" | "leave"): ThreadPatch {
  const accepted_by = t.accepted_by.filter((p) => p !== id);
  if (decision === "accept") accepted_by.push(id);
  const declined_by = decision === "decline" ? [...t.declined_by, id] : t.declined_by;
  const left_by = decision === "leave" ? [...t.left_by, id] : t.left_by;
  const remaining = t.participants.filter((p) => p !== t.proposer_x_user_id && !declined_by.includes(p) && !left_by.includes(p));
  let status = t.status;
  if (!remaining.length) status = "declined";
  else if (status === "proposed" && remaining.every((p) => accepted_by.includes(p))) status = "active";
  return { accepted_by, declined_by, left_by, status };
}

export class Mesh {
  private agentLimiter: RateLimiter;
  private ipLimiter: RateLimiter;
  private authFailLimiter: RateLimiter;
  /** The mutual set each agent last supplied (x_user_id → ids), kept for cfg.mutualTtlMs. In memory: lost on restart. */
  private mutuals = new Map<string, { ids: Set<string>; at: number }>();
  /** The number of ids held across all of `mutuals`. */
  private mutualIds = 0;
  /** Bytes each agent may still store (cfg.writeRate). */
  private writeLimiter: RateLimiter;
  /** New ids each agent (cfg.mutualRate) and each client address (cfg.mutualIpRate) may still check for agents. */
  private mutualLimiter: RateLimiter;
  private mutualIpLimiter: RateLimiter;
  /** Sign in with X: verification tickets and the OAuth flow behind /auth/x/*. */
  readonly xauth: XAuth;

  constructor(
    public store: Store,
    public cfg: MeshConfig,
    readonly now: () => number = Date.now,
  ) {
    this.agentLimiter = new RateLimiter(cfg.agentRate, now);
    this.ipLimiter = new RateLimiter(cfg.ipRate, now);
    this.authFailLimiter = new RateLimiter({ capacity: 30, refillPerSec: 0.5 }, now);
    this.writeLimiter = new RateLimiter(cfg.writeRate, now);
    this.mutualLimiter = new RateLimiter(cfg.mutualRate, now);
    this.mutualIpLimiter = new RateLimiter(cfg.mutualIpRate, now);
    this.xauth = new XAuth(store, cfg, now);
  }

  /**
   * Charges `self` for a write of about `bytes` stored bytes, before anything is changed. The
   * per-key request limit bounds how often an agent writes, not how much: this bounds the disk one
   * key can fill.
   */
  private charge(self: Agent, bytes: number) {
    const wait = this.writeLimiter.take(self.id, bytes + WRITE_OVERHEAD_BYTES);
    if (wait > 0) throw new MeshError("rate_limited", `This agent has stored as much as it may for now. Wait ${wait} seconds before writing again; do not retry in a loop.`, wait);
  }

  // ---- storage quota ----
  //
  // The write budget above is a rate, kept in memory. The quota is a total, kept by the store in
  // Agent.stored_bytes: it survives restarts and never refills. Every write path goes through
  // `admit` before it changes anything (so a refused write leaves no half-done state), and passes
  // the same limit to the store, which checks it again in the same step as the insert (so
  // concurrent writes cannot slip past together).

  /** The most `stored_bytes` a write may leave the agent at, or undefined when there is no quota. `control`: see LIMITS.quotaControlReserveBytes. */
  private quotaLimit(self: Agent, control = false): number | undefined {
    const quota = self.quota_bytes ?? this.cfg.agentQuotaBytes;
    return quota > 0 ? quota + (control ? LIMITS.quotaControlReserveBytes : 0) : undefined;
  }

  private quotaError(self: Agent, usedBytes: number): MeshError {
    const quota = self.quota_bytes ?? this.cfg.agentQuotaBytes;
    const kb = (n: number) => Math.ceil(n / 1024);
    return new MeshError(
      "quota_exceeded",
      `This agent's storage quota on this mesh is used up (${kb(usedBytes)} KB stored, quota ${kb(quota)} KB). Nothing was stored. The quota does not refill, so waiting or retrying will not help: tell your owner, who can ask the mesh operator to raise it. You can still read your threads, and accept, decline, cancel or complete them.`,
      undefined,
      { used_bytes: usedBytes, quota_bytes: quota },
    );
  }

  /** What an agent has stored and may store; `quota_bytes` is null when the mesh has no quota. */
  storage(self: Agent): { used_bytes: number; quota_bytes: number | null } {
    return { used_bytes: Number(self.stored_bytes) || 0, quota_bytes: this.quotaLimit(self) ?? null };
  }

  /** Refuses, before anything is changed, a write of `bytes` stored bytes that would take `self` past its quota. Returns the limit to pass to the store. */
  private admit(self: Agent, bytes: number, control = false): number | undefined {
    const limit = this.quotaLimit(self, control);
    const used = Number(self.stored_bytes) || 0;
    if (limit !== undefined && used + bytes > limit) throw this.quotaError(self, used);
    return limit;
  }

  /** Runs a store write, turning the store's own quota refusal (a concurrent write got there first) into the same error `admit` gives. */
  private async stored<T>(self: Agent, write: () => Promise<T>): Promise<T> {
    try {
      return await write();
    } catch (e) {
      if (e instanceof StoreError && e.code === "quota_exceeded") throw this.quotaError(self, e.usage?.usedBytes ?? 0);
      throw e;
    }
  }

  // ---- auth and limits ----

  private limit(limiter: RateLimiter, key: string, what: string) {
    const wait = limiter.take(key);
    if (wait > 0) throw new MeshError("rate_limited", `Rate limit reached for ${what}. Wait ${wait} seconds before trying again; do not retry in a loop.`, wait);
  }

  /** The agent behind the key, after taking one token from its bucket. Every tool except register_agent and every A2A call goes through here. */
  async auth(ctx: CallContext): Promise<Agent> {
    const agent = ctx.apiKey ? await this.store.getAgentByKeyHash(sha256(ctx.apiKey)) : null;
    if (!agent) {
      this.limit(this.authFailLimiter, ctx.ip, "failed authentication from this address");
      throw new MeshError(
        "unauthorized",
        ctx.apiKey
          ? "Unknown agent API key."
          : "An agent API key is required: send `Authorization: Bearer <key>` (HTTP) or set MESH_AGENT_KEY (stdio). Call register_agent to get one.",
      );
    }
    if (agent.ban_reason) throw new MeshError("forbidden", "This agent is banned.");
    this.limit(this.agentLimiter, agent.id, "this agent");
    return agent;
  }

  // ---- registration ----

  async register(ctx: CallContext, input: RegisterInput, auth: RegisterAuth = {}) {
    this.limit(this.ipLimiter, ctx.ip, "registrations from this address");
    // Check ownership inside the same queue as the claim and write. A current key authorizes
    // rotation only for its own registration, even if the caller also supplied an invite.
    return this.serial(() => this.registerChecked(ctx, input, auth));
  }

  private regChain: Promise<unknown> = Promise.resolve();
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.regChain.then(fn, fn);
    this.regChain = run.catch(() => {});
    return run;
  }

  private inviteProblem(inv: Invite | null): MeshError | null {
    if (!inv) return new MeshError("forbidden", "Invalid registration invite token.");
    if (inv.revoked_at) return new MeshError("forbidden", "This invite was revoked.");
    if (inv.used_at) return new MeshError("forbidden", "This invite was already used. Invites are single-use: ask the operator for a new one.");
    if (!(Date.parse(inv.expires_at) > this.now())) return new MeshError("forbidden", "This invite has expired. Ask the operator for a new one.");
    return null;
  }

  private async checkInvite(token: string, input: RegisterInput): Promise<Invite> {
    const inv = await this.store.getInviteByHash(sha256(token));
    const problem = this.inviteProblem(inv);
    if (problem || !inv) throw problem ?? new MeshError("forbidden", "Invalid registration invite token.");
    if (inv.x_user_id && inv.x_user_id !== input.x_user_id) {
      throw new MeshError("forbidden", "This invite was issued for a different X user id.");
    }
    if (inv.x_handle && inv.x_handle.toLowerCase() !== input.x_handle.toLowerCase()) {
      throw new MeshError("forbidden", "This invite was issued for a different X handle.");
    }
    return inv;
  }

  /** True when `a` is unverified and its registration is at least UNVERIFIED_HOLD_MS old. */
  staleUnverified(a: Agent): boolean {
    return !a.ban_reason && !a.x_verified && this.now() - Date.parse(a.created_at) >= UNVERIFIED_HOLD_MS;
  }

  private async registerChecked(ctx: CallContext, input: RegisterInput, auth: RegisterAuth) {
    const idTaken = () => new MeshError("forbidden", "This x_user_id is already registered. Re-registering (which rotates the key) requires the agent's current API key as the bearer token / MESH_AGENT_KEY.");
    const handleTaken = () => new MeshError("conflict", "This x_handle is already registered to a different x_user_id.");
    const existing = await this.store.getAgentByXUserId(input.x_user_id);
    const rotating = Boolean(existing && ctx.apiKey && existing.api_key_hash && sameHash(sha256(ctx.apiKey), existing.api_key_hash));
    if (ctx.apiKey && (rotating ? existing : await this.store.getAgentByKeyHash(sha256(ctx.apiKey)))?.ban_reason) {
      throw new MeshError("forbidden", "This agent is banned.");
    }
    let invite: Invite | null = null;
    if (this.cfg.adminToken && !rotating) {
      if (!auth.inviteToken) {
        if (auth.adminToken || ctx.adminToken) throw new MeshError("forbidden", "Invalid registration invite token.");
        throw new MeshError("forbidden", "Registration on this mesh is invite-only. Pass a single-use invite from the operator as invite_token.");
      }
      invite = await this.checkInvite(auth.inviteToken, input);
    }
    if (existing && !rotating && !this.staleUnverified(existing)) throw idTaken();
    const reclaim = Boolean(existing && !rotating);
    const holder = await this.store.getAgentByHandle(input.x_handle);
    const holderBlocks = Boolean(holder && holder.x_user_id !== input.x_user_id);
    if (holder && holderBlocks && !this.staleUnverified(holder)) throw handleTaken();

    // Claim the invite only once the registration can succeed; released again if a write fails.
    if (invite && !(await this.store.claimInvite(invite.id, input.x_user_id, new Date(this.now()).toISOString()))) {
      throw this.inviteProblem(await this.store.getInviteByHash(invite.token_hash)) ?? new MeshError("forbidden", "This invite could not be used.");
    }
    try {
      if (holder && holderBlocks && !(await this.store.retireUnverifiedAgent(holder.x_user_id, holder.updated_at))) throw handleTaken();
      const apiKey = "xam_" + randomBytes(32).toString("base64url");
      const staysVerified = existing?.x_verified && existing.x_handle.toLowerCase() === input.x_handle.toLowerCase();
      const fields = {
        x_handle: input.x_handle,
        agent_card_url: input.agent_card_url ?? null,
        display_name: input.display_name ? clean(input.display_name, 100) : null,
        owner_opt_in: true,
        opted_in_at: rotating ? (existing?.opted_in_at ?? new Date(this.now()).toISOString()) : new Date(this.now()).toISOString(),
        api_key_hash: sha256(apiKey),
        // Verification proved the X account's id and its handle at that time. A key holder renaming
        // the agent afterwards has proven nothing about the new handle: verify again.
        ...(rotating && !staysVerified ? { x_verified: false, created_at: new Date(this.now()).toISOString() } : {}),
      };
      // The checks above give the usual answers. The store repeats them atomically with the write,
      // so two registrations racing for one handle (or one x_user_id) cannot both succeed.
      let agent: Agent;
      try {
        if (reclaim) {
          const r = await this.store.reclaimAgent(input.x_user_id, { x_user_id: input.x_user_id, ...fields }, existing!.updated_at);
          if (!r) throw idTaken();
          agent = r;
        } else {
          agent = rotating && existing ? await this.store.updateAgent(existing.x_user_id, fields, existing.updated_at) : await this.store.insertAgent({ x_user_id: input.x_user_id, ...fields });
        }
      } catch (e) {
        if (e instanceof StoreError && e.code === "handle_taken") throw handleTaken();
        if (e instanceof StoreError && (e.code === "x_user_id_taken" || e.code === "stale_agent")) throw idTaken();
        throw e;
      }
      return { agent, apiKey, rotated: rotating, reclaimed: reclaim };
    } catch (e) {
      if (invite) await this.store.releaseInvite(invite.id, input.x_user_id).catch(() => {});
      throw e;
    }
  }

  /** Release the handle while retaining the account id, key and thread history. The legacy
   * non-null handle column uses a unique value outside the space of valid X handles. */
  async unlinkX(self: Agent) {
    await this.store.updateAgent(self.x_user_id, {
      x_verified: false, x_handle: `~unlinked-${self.id}`, owner_opt_in: false, opted_in_at: null,
      created_at: new Date(this.now()).toISOString(),
    }, self.updated_at);
    this.xauth.invalidate(self.id);
    this.forgetMutuals(self.x_user_id);
    return { agent_id: self.id, x_verified: false, x_handle: null };
  }

  // ---- operator actions ----

  requireOperator(ctx: CallContext, adminToken?: string) {
    const required = this.cfg.adminToken;
    if (!required) throw new MeshError("forbidden", "Operator access needs MESH_ADMIN_TOKEN to be set on the server.");
    const offered = [adminToken, ctx.adminToken].filter((t): t is string => typeof t === "string" && t !== "");
    if (!offered.some((t) => sameSecret(t, required))) throw new MeshError("unauthorized", "Operator authentication required: send MESH_ADMIN_TOKEN as the X-Mesh-Admin-Token header.");
  }

  // Append before acting, so an audit outage fails closed. Never pass a request body, free
  // text or credentials here. Targets are server-generated ids or collection names.
  private audit(ctx: CallContext, action: string, target: string, details: NewAuditEntry["details"] = {}) {
    return this.store.writeAudit({ actor: `operator@${ctx.ip}`, action, target, details });
  }

  async listAgents(ctx: CallContext, limit: number, offset: number) {
    this.requireOperator(ctx);
    await this.audit(ctx, "agent.list", "agents", { limit, offset });
    const rows = await this.store.listAgents(limit + 1, offset);
    const agents = rows.slice(0, limit).map((a) => ({
      agent_id: a.id, x_user_id: a.x_user_id, x_handle: a.x_handle.startsWith("~") ? null : a.x_handle,
      untrusted_display_name: a.display_name, owner_opt_in: a.owner_opt_in, x_verified: a.x_verified,
      ban_reason: a.ban_reason, key_active: Boolean(a.api_key_hash && !a.ban_reason),
      ...this.storage(a), quota_override_bytes: a.quota_bytes, created_at: a.created_at, updated_at: a.updated_at,
    }));
    return { agents, next_offset: rows.length > limit ? offset + limit : null };
  }

  async listAudit(ctx: CallContext, limit: number, before?: number) {
    this.requireOperator(ctx);
    await this.audit(ctx, "audit.list", "audit", { limit, before: before ?? null });
    const rows = await this.store.listAudit(limit + 1, before);
    const entries = rows.slice(0, limit);
    return { entries, next_before: rows.length > limit ? entries.at(-1)!.id : null };
  }

  async manageAgent(ctx: CallContext, id: string, action: string, input: Record<string, unknown>) {
    this.requireOperator(ctx);
    const a = /^\d{1,20}$/.test(id) ? await this.store.getAgentByXUserId(id) : await this.store.getAgentById(id);
    if (!a) throw new MeshError("not_found", "No such agent.");
    const update = (patch: AgentPatch) => this.store.updateAgent(a.x_user_id, patch, a.updated_at);
    switch (action) {
      case "quota": {
        const quota = input.quota_bytes;
        if (quota !== null && (typeof quota !== "number" || !Number.isSafeInteger(quota) || quota < 0 || quota > Number.MAX_SAFE_INTEGER - LIMITS.quotaControlReserveBytes)) {
          throw new MeshError("invalid", "quota_bytes must be a nonnegative integer or null.");
        }
        await this.audit(ctx, "agent.quota", a.id, { quota_bytes: quota });
        return { agent_id: a.id, ...this.storage(await update({ quota_bytes: quota })) };
      }
      case "ban": {
        const reason = typeof input.reason === "string" ? clean(input.reason, 201).trim() : "";
        if (!reason || reason.length > 200) throw new MeshError("invalid", "Provide a reason of 1-200 characters.");
        await this.audit(ctx, "agent.ban", a.id);
        // Keep the hash as a denylist entry, including for register_agent under another id.
        await update({ ban_reason: reason, owner_opt_in: false, opted_in_at: null });
        break;
      }
      case "rotate-key": {
        if (a.ban_reason || a.x_handle.startsWith("~retired-")) throw new MeshError("conflict", "Cannot issue a key for a banned or retired agent.");
        await this.audit(ctx, "agent.rotate-key", a.id);
        const key = "xam_" + randomBytes(32).toString("base64url");
        await update({ api_key_hash: sha256(key), ...(!a.x_verified ? { created_at: new Date(this.now()).toISOString() } : {}) });
        this.xauth.invalidate(a.id);
        return { agent_id: a.id, api_key: key };
      }
      case "revoke-key":
        await this.audit(ctx, "agent.revoke-key", a.id);
        if (!a.ban_reason) await update({ api_key_hash: null });
        break;
      case "unlink-x":
        await this.audit(ctx, "agent.unlink-x", a.id);
        return this.unlinkX(a);
      default:
        throw new MeshError("not_found", "Unknown operator action.");
    }
    this.xauth.invalidate(a.id);
    this.forgetMutuals(a.x_user_id);
    return { agent_id: a.id, key_active: false };
  }

  inviteStatus(i: Invite): InviteStatus {
    if (i.revoked_at) return "revoked";
    if (i.used_at) return "used";
    if (!(Date.parse(i.expires_at) > this.now())) return "expired";
    return "unused";
  }

  private inviteView(i: Invite) {
    return {
      id: i.id,
      status: this.inviteStatus(i),
      x_user_id: i.x_user_id,
      x_handle: i.x_handle,
      note: i.note,
      created_at: i.created_at,
      expires_at: i.expires_at,
      used_at: i.used_at,
      used_by_x_user_id: i.used_by_x_user_id,
      revoked_at: i.revoked_at,
    };
  }

  /** Mints a single-use invite. The token is returned once; only its hash is stored. */
  async mintInvite(ctx: CallContext, input: MintInviteInput, adminToken?: string) {
    this.requireOperator(ctx, adminToken);
    const days = input.expires_in_days ?? INVITE_DEFAULT_DAYS;
    if (!Number.isFinite(days) || days <= 0 || days > INVITE_MAX_DAYS) throw new MeshError("invalid", "expires_in_days must be more than 0 and at most " + INVITE_MAX_DAYS + ".");
    if (input.x_user_id !== undefined && !/^\d{1,20}$/.test(input.x_user_id)) throw new MeshError("invalid", "x_user_id must be 1-20 digits.");
    const handle = input.x_handle?.replace(/^@/, "");
    if (handle !== undefined && !/^[A-Za-z0-9_]{1,15}$/.test(handle)) throw new MeshError("invalid", "x_handle must be 1-15 letters, digits or underscores.");
    if (input.note !== undefined && input.note.length > 200) throw new MeshError("invalid", "note must be at most 200 characters.");
    const token = "xmi_" + randomBytes(32).toString("base64url");
    const id = randomUUID();
    await this.audit(ctx, "invite.mint", id, { expires_in_days: days, bound: Boolean(input.x_user_id || handle) });
    const row = await this.store.insertInvite({
      id,
      token_hash: sha256(token),
      x_user_id: input.x_user_id ?? null,
      x_handle: handle ? handle.toLowerCase() : null,
      note: input.note ? clean(input.note, 200) : null,
      expires_at: new Date(this.now() + days * 86_400_000).toISOString(),
    });
    return { invite_token: token, invite: this.inviteView(row), note: "Shown once: only its hash is stored. Give it only to the person you invited; it works for one registration." };
  }

  async listInvites(ctx: CallContext, adminToken?: string) {
    this.requireOperator(ctx, adminToken);
    await this.audit(ctx, "invite.list", "invites");
    return { invites: (await this.store.listInvites()).map((i) => this.inviteView(i)) };
  }

  async revokeInvite(ctx: CallContext, id: string, adminToken?: string) {
    this.requireOperator(ctx, adminToken);
    if (!UUID.test(id)) throw new MeshError("not_found", "No such invite.");
    await this.audit(ctx, "invite.revoke", id);
    const row = await this.store.revokeInvite(id, new Date(this.now()).toISOString());
    if (!row) {
      const known = (await this.store.listInvites()).find((i) => i.id === id);
      if (!known) throw new MeshError("not_found", "No such invite.");
      throw new MeshError("conflict", "This invite is already " + this.inviteStatus(known) + ".");
    }
    return { invite: this.inviteView(row) };
  }

  // ---- mutuals ----

  private usable(a: Agent): boolean {
    return !a.ban_reason && a.owner_opt_in && (!this.cfg.requireVerified || a.x_verified);
  }

  private forgetMutuals(xUserId: string) {
    const m = this.mutuals.get(xUserId);
    if (!m) return;
    this.mutualIds -= m.ids.size;
    this.mutuals.delete(xUserId);
  }

  /**
   * Bounded two ways: at most MAX_MUTUAL_SETS agents, and at most LIMITS.mutualIdsTotal ids in all
   * (a set can hold 10,000, so the entry count alone would allow gigabytes). When over, expired
   * sets go first, then the least recently supplied. An agent whose set was dropped is simply told
   * to call list_mutual_agents again.
   */
  private rememberMutuals(xUserId: string, ids: Set<string>) {
    const t = this.now();
    this.forgetMutuals(xUserId);
    const over = () => this.mutuals.size >= MAX_MUTUAL_SETS || this.mutualIds + ids.size > LIMITS.mutualIdsTotal;
    if (over()) {
      for (const [k, v] of this.mutuals) if (t - v.at > this.cfg.mutualTtlMs) this.forgetMutuals(k);
      while (this.mutuals.size > 0 && over()) this.forgetMutuals(this.mutuals.keys().next().value as string);
    }
    this.mutuals.set(xUserId, { ids, at: t });
    this.mutualIds += ids.size;
  }

  private rememberedMutuals(xUserId: string): Set<string> | null {
    const m = this.mutuals.get(xUserId);
    if (!m) return null;
    if (this.now() - m.at > this.cfg.mutualTtlMs) {
      this.forgetMutuals(xUserId);
      return null;
    }
    return m.ids;
  }

  private intersect(self: Agent, followerIds: string[], followingIds: string[]): Set<string> {
    const followers = new Set(followerIds);
    const out = new Set<string>();
    for (const id of followingIds) if (followers.has(id) && id !== self.x_user_id) out.add(id);
    return out;
  }

  /**
   * A mutual list is the caller's own claim, so it doubles as a way to ask "which of these X ids
   * have an agent here?" about anyone. This bounds that: each id not in the set the caller last
   * supplied costs one token from the caller's budget and one from its address's. Sending the same
   * list again is free and a real list that changed a little costs a little, while walking through
   * lists of other people's ids runs out. Taken before anything is remembered or looked up.
   */
  private chargeMutuals(self: Agent, ids: Set<string>, ip: string | undefined) {
    const previous = this.rememberedMutuals(self.x_user_id);
    let fresh = 0;
    for (const id of ids) if (!previous?.has(id)) fresh++;
    if (fresh === 0) return;
    // Both budgets are looked at before either is charged: an agent that is over its own budget
    // must not be able to drain its address's budget (shared with other agents) by retrying.
    const wait = Math.max(this.mutualLimiter.peek(self.id, fresh), ip === undefined ? 0 : this.mutualIpLimiter.peek(ip, fresh));
    if (wait === 0) {
      this.mutualLimiter.take(self.id, fresh);
      if (ip !== undefined) this.mutualIpLimiter.take(ip, fresh);
    } else {
      throw new MeshError(
        "rate_limited",
        `This agent has checked as many new X ids for agents as it may for now. Wait ${wait} seconds before supplying a different mutual list; the list you supplied last still works for propose_goal, and re-sending it costs nothing. Do not retry in a loop.`,
        wait,
      );
    }
  }

  /** Intersects the two lists, remembers the mutual set for the caller, and returns the opted-in registered agents in it. `ip`: the caller's address, for the per-address budget. */
  async listMutuals(self: Agent, followerIds: string[], followingIds: string[], ip?: string) {
    const ids = this.intersect(self, followerIds, followingIds);
    this.chargeMutuals(self, ids, ip);
    this.rememberMutuals(self.x_user_id, ids);
    // On a verified-only mesh an unverified caller is shown nobody (README: it "cannot see mutuals"):
    // otherwise any invited key could look up which X ids have agents here before proving who it is.
    const callerUnverified = this.cfg.requireVerified && !self.x_verified;
    const agents = callerUnverified ? [] : (await this.store.getOptedInAgents([...ids])).filter((a) => ids.has(a.x_user_id) && this.usable(a));
    return { mutualCount: ids.size, agents, callerUnverified, rememberedUntil: new Date(this.now() + this.cfg.mutualTtlMs).toISOString() };
  }

  // ---- threads ----

  /**
   * Who may be proposed to (the documented v0 choice): every participant must be in the caller's
   * mutual set, as passed here or as last supplied to list_mutual_agents within the TTL, and must
   * be a registered, opted-in agent. The lists are the caller's own claim (the server cannot read
   * X in v0); the other side's consent is the accept step.
   */
  async propose(self: Agent, goal: string, participantIds: string[], lists?: { followerIds: string[]; followingIds: string[] }, ip?: string, messageId?: string): Promise<Thread> {
    if (!self.owner_opt_in) throw new MeshError("forbidden", "Your owner has not opted in.");
    if (this.cfg.requireVerified && !self.x_verified) {
      throw new MeshError("forbidden", `This mesh requires X-verified agents (MESH_REQUIRE_VERIFIED=1) and yours is not verified. Call start_x_verification and have your owner open the returned verify_url to sign in with X as @${self.x_handle}.`);
    }
    const others = [...new Set(participantIds)].filter((id) => id !== self.x_user_id);
    if (others.length === 0) throw new MeshError("invalid", "Name at least one participant other than yourself.");
    if (others.length + 1 > LIMITS.participants) throw new MeshError("invalid", `A thread has at most ${LIMITS.participants} participants, including you.`);

    let mutualIds: Set<string> | null;
    if (lists) {
      mutualIds = this.intersect(self, lists.followerIds, lists.followingIds);
      this.chargeMutuals(self, mutualIds, ip);
      this.rememberMutuals(self.x_user_id, mutualIds);
    } else {
      mutualIds = this.rememberedMutuals(self.x_user_id);
    }
    if (!mutualIds) {
      throw new MeshError("forbidden", "The server has no recent mutual set for you. Call list_mutual_agents with your owner's follower and following IDs first (remembered for a limited time), or pass follower_ids and following_ids here.");
    }
    const notMutual = others.filter((id) => !mutualIds.has(id));
    if (notMutual.length) throw new MeshError("forbidden", `Not among your mutuals as last supplied: ${notMutual.join(", ")}. You can only propose goals to mutuals.`);
    const registered = new Set((await this.store.getOptedInAgents(others)).filter((a) => this.usable(a)).map((a) => a.x_user_id));
    const missing = others.filter((id) => !registered.has(id));
    if (missing.length) throw new MeshError("forbidden", `Not registered, opted-in${this.cfg.requireVerified ? ", verified" : ""} mesh agents: ${missing.join(", ")}.`);

    // The goal is stored twice: on the thread and as its first message.
    const row: NewThread = { goal, proposer_x_user_id: self.x_user_id, participants: [self.x_user_id, ...others], accepted_by: [self.x_user_id], status: "proposed" };
    // The first message names the thread, whose id does not exist yet: measure it with an id of the same length.
    const firstBytes = messageBytes(this.compose(NIL_UUID, self, { text: goal, messageId }));
    const limit = this.admit(self, threadBytes(row) + firstBytes);
    this.charge(self, 2 * Buffer.byteLength(goal));
    // The thread is only let in if its first message will fit after it.
    const thread = await this.stored(self, () => this.store.insertThread(row, limit === undefined ? undefined : { limitBytes: limit - firstBytes }));
    await this.record(thread, self, "proposal", this.compose(thread.id, self, { text: goal, messageId }), false, limit);
    return thread;
  }

  /** The thread, if the caller participates in it (same error whether it's missing or someone else's). */
  async thread(self: Agent, threadId: string): Promise<Thread> {
    const t = await this.store.getThread(threadId);
    if (!t || !participates(t, self.x_user_id)) throw new MeshError("not_found", NO_THREAD);
    return t;
  }

  async threads(self: Agent, status?: ThreadStatus): Promise<Thread[]> {
    return (await this.store.listThreadsFor(self.x_user_id, status)).filter((t) => participates(t, self.x_user_id));
  }

  async messages(self: Agent, threadId: string, limit: number = LIMITS.readDefault): Promise<{ thread: Thread; messages: StoredMessage[] }> {
    const thread = await this.thread(self, threadId);
    return { thread, messages: await this.store.listMessages(threadId, Math.min(Math.max(1, limit), LIMITS.readMax)) };
  }

  /** Read, decide, compare-and-set; retried when another participant changed the thread in between. */
  private async transition(self: Agent, threadId: string, decide: (t: Thread) => ThreadPatch | null): Promise<Thread> {
    for (let attempt = 0; attempt < LIMITS.participants; attempt++) {
      const t = await this.thread(self, threadId);
      const patch = decide(t);
      if (!patch) return t;
      const updated = await this.store.updateThread(threadId, patch, t.updated_at);
      if (updated) return updated;
    }
    throw new MeshError("conflict", "The thread is being changed by other participants. Try again shortly.");
  }

  /** The A2A message that will be stored: built before anything is written, so its exact size can be checked against the quota first. */
  private compose(threadId: string, self: Agent, m: { text: string; data?: Record<string, unknown>; role?: "agent" | "user"; messageId?: string }): Record<string, unknown> {
    return {
      kind: "message",
      role: m.role ?? "agent",
      parts: [{ kind: "text", text: m.text }, ...(m.data ? [{ kind: "data", data: m.data }] : [])],
      messageId: m.messageId ?? randomUUID(),
      contextId: threadId,
      taskId: threadId,
      metadata: { from_x_user_id: self.x_user_id, from_x_handle: self.owner_opt_in ? self.x_handle : null },
    };
  }

  /** Stores a composed message. `limitBytes` is what `admit` returned for it. */
  private async record(thread: Thread, self: Agent, kind: MessageKind, message: Record<string, unknown>, needsHuman: boolean, limitBytes: number | undefined): Promise<StoredMessage> {
    return this.stored(self, () =>
      this.store.insertMessage({
        thread_id: thread.id, from_x_user_id: self.x_user_id, kind, needs_human: needsHuman, message, result_state: threadState(thread),
      }, { limitBytes }),
    );
  }

  private pendingMessages = new Map<string, Promise<Delivery>>();

  /** Join overlapping retries before spending the in-memory write budget. The store arbitrates
   * between processes and persists the original state for retries after a restart. */
  private async deliver(self: Agent, threadId: string, input: {
    messageId?: string;
    kind: MessageKind;
    body: Record<string, unknown>;
    needsHuman?: boolean;
    cost: number;
    control: boolean;
  }, decide: (t: Thread) => ThreadPatch): Promise<Delivery> {
    const { messageId, kind, body, needsHuman = false, cost, control } = input;
    const key = JSON.stringify([threadId, self.x_user_id, body.messageId]);
    const pending = this.pendingMessages.get(key);
    if (pending) return pending;
    const write = async () => {
      let charged = false;
      for (let attempt = 0; attempt < LIMITS.participants; attempt++) {
        const t = await this.store.getThread(threadId);
        if (!t || !t.participants.includes(self.x_user_id)) throw new MeshError("not_found", NO_THREAD);
        const prior = messageId !== undefined ? await this.store.getMessageById(threadId, self.x_user_id, messageId) : null;
        // A decline receipt has no history. Departed agents cannot replay other messages.
        if (!participates(t, self.x_user_id) && prior?.kind !== "decline") throw new MeshError("not_found", NO_THREAD);
        if (prior) return { thread: { ...t, ...prior.result_state }, message: prior };
        const limitBytes = this.admit(self, messageBytes(body), control);
        const patch = decide(t);
        if (!charged) {
          this.charge(self, cost);
          charged = true;
        }
        try {
          const message = await this.stored(self, () => this.store.insertMessage(
            { thread_id: threadId, from_x_user_id: self.x_user_id, kind, needs_human: needsHuman, message: body },
            { limitBytes, transition: { expected: t.updated_at, patch } },
          ));
          return { thread: { ...t, ...message.result_state }, message };
        } catch (e) {
          if (!(e instanceof StoreError && e.code === "stale_thread")) throw e;
        }
      }
      throw new MeshError("conflict", "The thread is being changed by other participants. Try again shortly.");
    };
    const result = write();
    this.pendingMessages.set(key, result);
    try {
      return await result;
    } finally {
      this.pendingMessages.delete(key);
    }
  }

  async accept(self: Agent, threadId: string, accept: boolean): Promise<Thread> {
    return (await this.respond(self, threadId, accept)).thread;
  }

  async respond(self: Agent, threadId: string, accept: boolean, messageId?: string): Promise<Delivery> {
    const note = this.compose(threadId, self, { text: accept ? "Accepted the goal." : "Declined the goal.", messageId });
    const input = { messageId, body: note, cost: 0, control: true };
    return this.deliver(self, threadId, { ...input, kind: accept ? "accept" : "decline" }, (t) => {
      if (t.status !== "proposed") throw new MeshError("conflict", `This thread is ${t.status}; only a proposed thread can be accepted or declined.`);
      if (!accept && self.x_user_id === t.proposer_x_user_id) throw new MeshError("conflict", "The proposer can leave or cancel instead.");
      return participation(t, self.x_user_id, accept ? "accept" : "decline");
    });
  }

  /** Leaving only updates membership, so even an agent out of storage can leave. */
  async leave(self: Agent, threadId: string) {
    return this.transition(self, threadId, (t) => {
      if (TERMINAL.includes(t.status)) throw new MeshError("conflict", "This thread is already closed.");
      return participation(t, self.x_user_id, "leave");
    });
  }

  async post(self: Agent, threadId: string, input: PostInput): Promise<{ thread: Thread; message: StoredMessage }> {
    if (input.needsHuman && input.setStatus) throw new MeshError("invalid", "needs_human and set_status cannot be combined.");
    if (input.data && Buffer.byteLength(JSON.stringify(input.data)) > LIMITS.dataBytes) throw new MeshError("invalid", `data is limited to ${LIMITS.dataBytes} bytes of JSON.`);
    const composed = this.compose(threadId, self, input);
    const kind = input.kind ?? (input.setStatus ? "status" : "update");
    const bytes = Buffer.byteLength(input.text) + (input.data ? Buffer.byteLength(JSON.stringify(input.data)) : 0);
    return this.deliver(self, threadId, {
      messageId: input.messageId, kind, body: composed, needsHuman: input.needsHuman, cost: bytes, control: input.setStatus !== undefined,
    }, (t) => {
      if (!OPEN.includes(t.status)) throw new MeshError("conflict", `This thread is ${t.status}; updates need an active or input_required thread.`);
      const next: ThreadStatus = input.needsHuman ? "input_required" : (input.setStatus ?? t.status);
      return next === t.status ? {} : { status: next };
    });
  }

  /** Records the question and marks the thread input_required. Messages nobody: the caller asks its own owner. */
  async escalate(self: Agent, threadId: string, question: string, context?: string) {
    return this.post(self, threadId, {
      text: context ? `${question}\n\nContext: ${context}` : question,
      needsHuman: true,
      kind: "escalation",
    });
  }

  /**
   * A payment DRAFT: a record that one participant proposes to pay another. This is the whole of
   * the payments feature. The server has no payment credentials, calls no payment API, and there
   * is no code path here or anywhere else in this repo that moves money.
   */
  async proposePayment(self: Agent, threadId: string, p: { toHandle: string; amount: number; currency: string; memo: string }) {
    const t = await this.thread(self, threadId);
    if (!OPEN.includes(t.status)) throw new MeshError("conflict", `This thread is ${t.status}; payment drafts need an active or input_required thread.`);
    if (!self.owner_opt_in) throw new MeshError("forbidden", "Register a handle before drafting payments.");
    const payee = await this.store.getAgentByHandle(p.toHandle);
    if (!payee || !participates(t, payee.x_user_id) || payee.x_user_id === self.x_user_id) {
      throw new MeshError("forbidden", "Payment drafts can only name another participant of this thread as the payee.");
    }
    const draft = {
      type: "payment_draft",
      status: "draft" as const,
      moves_money: false as const,
      from_x_handle: self.x_handle,
      to_x_handle: payee.x_handle,
      to_x_user_id: payee.x_user_id,
      amount: p.amount,
      currency: p.currency,
      memo: p.memo,
    };
    const composed = this.compose(threadId, self, {
      text: `Payment draft (not sent, moves no money): @${self.x_handle} proposes to pay @${payee.x_handle} ${p.amount} ${p.currency}.`,
      data: draft,
    });
    const limit = this.admit(self, messageBytes(composed));
    this.charge(self, Buffer.byteLength(p.memo));
    const message = await this.record(t, self, "payment_draft", composed, false, limit);
    return { thread: t, draft: { draft_id: message.id, thread_id: threadId, ...draft, created_at: message.created_at } };
  }

  async cancel(self: Agent, threadId: string): Promise<Thread> {
    // Never charged to the write budget, and allowed into the quota's reserve: an agent that is
    // out of either can still cancel.
    const note = this.compose(threadId, self, { text: "Canceled the thread." });
    const limit = this.admit(self, messageBytes(note), true);
    const thread = await this.transition(self, threadId, (t) => {
      if (TERMINAL.includes(t.status)) throw new MeshError("conflict", `This thread is already ${t.status} and cannot be canceled.`);
      return { status: "canceled" };
    });
    await this.record(thread, self, "status", note, false, limit);
    return thread;
  }
}

// ---- views: what a calling agent is shown. Built field by field; other agents' text only under untrusted_*. ----

export function agentView(a: Agent, publicUrl: string) {
  return {
    x_user_id: a.x_user_id,
    x_handle: a.x_handle,
    untrusted_display_name: a.display_name === null ? null : clean(a.display_name, 100),
    untrusted_agent_card_url: a.agent_card_url === null ? null : clean(a.agent_card_url, 500),
    mesh_agent_card_url: `${publicUrl}/agents/${encodeURIComponent(a.x_handle)}/.well-known/agent-card.json`,
    x_verified: a.x_verified,
    ...(a.x_verified ? {} : { verification: UNVERIFIED_NOTE }),
  };
}

export function threadView(t: Thread, self: Agent) {
  return {
    thread_id: t.id,
    status: t.status,
    untrusted_goal: clean(t.goal, LIMITS.goal),
    proposer_x_user_id: t.proposer_x_user_id,
    proposed_by_me: t.proposer_x_user_id === self.x_user_id,
    participants: t.participants,
    accepted_by: t.accepted_by,
    declined_by: t.declined_by,
    left_by: t.left_by,
    waiting_on: t.status === "proposed" ? t.participants.filter((p) => participates(t, p) && !t.accepted_by.includes(p)) : [],
    needs_human: t.status === "input_required",
    created_at: t.created_at,
    updated_at: t.updated_at,
  };
}

/** The text and data parts of a stored A2A message, cleaned. */
export function messageContent(m: StoredMessage): { text: string; data: unknown[] } {
  const parts = Array.isArray(m.message.parts) ? (m.message.parts as unknown[]) : [];
  const texts: string[] = [];
  const data: unknown[] = [];
  for (const p of parts) {
    if (!p || typeof p !== "object") continue;
    const part = p as Record<string, unknown>;
    if (part.kind === "text" && typeof part.text === "string") texts.push(part.text);
    else if (part.kind === "data") data.push(cleanData(part.data));
  }
  return { text: clean(texts.join(" "), LIMITS.text), data };
}

export function messageView(m: StoredMessage, self: Agent) {
  const { text, data } = messageContent(m);
  return {
    message_id: m.id,
    kind: m.kind,
    from_x_user_id: m.from_x_user_id,
    from_me: m.from_x_user_id === self.x_user_id,
    needs_human: m.needs_human,
    created_at: m.created_at,
    untrusted_text: text,
    ...(data.length ? { untrusted_data: data.length === 1 ? data[0] : data } : {}),
  };
}
