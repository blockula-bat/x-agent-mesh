// Persistence. `SqliteStore` (./sqlite-store.ts, a local file) is the default. `SupabaseStore` is
// optional: it talks to the mesh_* tables of a Supabase project (public schema, RLS on,
// service-role only; DDL in supabase/migrations). `MemoryStore` is for tests and throwaway runs.
import { randomUUID } from "node:crypto";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import { SqliteStore } from "./sqlite-store.js";
import { inviteUnavailable, sameHash, staleThread, staleAgent, handleTaken, messageBytes, quotaExceeded, threadBytes, xUserIdTaken, type WriteOptions } from "./store-shared.js";

export { SqliteStore };
export { MESSAGE_OVERHEAD_BYTES, messageBytes, StoreError, THREAD_OVERHEAD_BYTES, threadBytes, type StoreErrorCode, type WriteOptions } from "./store-shared.js";

export type ThreadStatus = "proposed" | "active" | "input_required" | "completed" | "declined" | "canceled";
export type MessageKind = "proposal" | "accept" | "decline" | "update" | "escalation" | "payment_draft" | "status";

export interface Agent {
  id: string;
  x_user_id: string;
  x_handle: string;
  agent_card_url: string | null;
  display_name: string | null;
  owner_opt_in: boolean;
  opted_in_at: string | null;
  x_verified: boolean;
  api_key_hash: string | null;
  ban_reason: string | null;
  quota_bytes: number | null;
  /**
   * Bytes this agent has stored: the threads it proposed and the messages it sent (the formula is
   * in store-shared.ts). Kept by the store with every write; it is what the storage quota is
   * measured against. A Supabase database without the quota migration has no such column: read it
   * as 0 there.
   */
  stored_bytes: number;
  created_at: string;
  updated_at: string;
}

export interface AuditEntry {
  id: number;
  actor: string;
  action: string;
  target: string;
  created_at: string;
  details: Record<string, number | boolean | null>;
}
export type NewAuditEntry = Omit<AuditEntry, "id" | "created_at">;

export interface Thread {
  id: string;
  goal: string;
  proposer_x_user_id: string;
  participants: string[];
  accepted_by: string[];
  declined_by: string[];
  left_by: string[];
  status: ThreadStatus;
  created_at: string;
  updated_at: string;
}

export interface StoredMessage {
  id: string;
  thread_id: string;
  from_x_user_id: string;
  kind: MessageKind;
  /** Snapshot of mutable fields for idempotent replies. Never included in message views. */
  result_state?: ThreadState | null;
  /** An A2A Message object. */
  message: Record<string, unknown>;
  needs_human: boolean;
  created_at: string;
}

export type NewAgent = Pick<Agent, "x_user_id" | "x_handle" | "agent_card_url" | "display_name" | "owner_opt_in" | "opted_in_at" | "api_key_hash">;
/** `x_verified` is set only by the X OAuth callback (src/xauth.ts) and cleared when a verified agent changes its handle. */
export type AgentPatch = Partial<Pick<Agent, "x_handle" | "agent_card_url" | "display_name" | "owner_opt_in" | "opted_in_at" | "api_key_hash" | "x_verified" | "created_at" | "ban_reason" | "quota_bytes">>;
export type NewThread = Pick<Thread, "goal" | "proposer_x_user_id" | "participants" | "accepted_by" | "status">;
export type ThreadPatch = Partial<Pick<Thread, "accepted_by" | "declined_by" | "left_by" | "status">>;
export type ThreadState = Pick<Thread, "status" | "accepted_by" | "declined_by" | "left_by" | "updated_at">;
export function threadState({ status, accepted_by, declined_by, left_by, updated_at }: Thread): ThreadState {
  return { status, accepted_by, declined_by, left_by, updated_at };
}
export function participation(t: Thread, id: string, decision: "accept" | "decline" | "leave"): ThreadPatch {
  const accepted_by = t.accepted_by.filter((p) => p !== id);
  if (decision === "accept") accepted_by.push(id);
  const declined_by = decision === "decline" ? [...t.declined_by, id] : t.declined_by;
  const left_by = decision === "leave" ? [...t.left_by, id] : t.left_by;
  const remaining = t.participants.filter((p) => p !== t.proposer_x_user_id && !declined_by.includes(p) && !left_by.includes(p));
  let status = t.status;
  if (!remaining.length && (status === "active" || status === "proposed" || status === "input_required")) status = "declined";
  else if (status === "proposed" && remaining.every((p) => accepted_by.includes(p))) status = "active";
  return { accepted_by, declined_by, left_by, status };
}

/** Side effects of a registration. The store commits these only if the agent write succeeds. */
export interface RegistrationOptions {
  invite?: { id: string; at: string };
  retire?: { x_user_id: string; updated_at: string };
}

export interface ThreadOptions extends WriteOptions {
  /** Create the first message with its thread, provided all registrations are still current. */
  proposal?: { id: string; message: Record<string, unknown>; versions: Record<string, string> };
}

export interface MessageOptions extends WriteOptions {
  /** Apply this patch atomically with the insert, returning stale_thread on a version mismatch. */
  transition?: { expected: string; patch: ThreadPatch; versions?: Record<string, string> };
}
export type NewMessage = Pick<StoredMessage, "thread_id" | "from_x_user_id" | "kind" | "message" | "needs_human"> & { id?: string; result_state?: ThreadState | null };

export interface Store {
  readonly kind: "supabase" | "sqlite" | "memory";
  getAgentById(id: string): Promise<Agent | null>;
  listAgents(limit: number, offset: number): Promise<Agent[]>;
  writeAudit(entry: NewAuditEntry): Promise<void>;
  listAudit(limit: number, before?: number): Promise<AuditEntry[]>;
  getAgentByXUserId(xUserId: string): Promise<Agent | null>;
  /** Case-insensitive. */
  getAgentByHandle(handle: string): Promise<Agent | null>;
  getAgentByKeyHash(hash: string): Promise<Agent | null>;
  /** The opted-in agents among `xUserIds` (never a non-opted-in one). */
  getOptedInAgents(xUserIds: string[]): Promise<Agent[]>;
  /**
   * Check and write are one step: of two concurrent calls for one handle (any case) or one
   * x_user_id, exactly one succeeds and the other gets a StoreError (`handle_taken` / `x_user_id_taken`).
   */
  insertAgent(a: NewAgent, registration?: RegistrationOptions): Promise<Agent>;
  /** A patch that sets `x_handle` to one another agent holds (any case) gets StoreError `handle_taken`. */
  updateAgent(xUserId: string, patch: AgentPatch, ifUpdatedAt?: string, registration?: RegistrationOptions): Promise<Agent>;
  /** Adds the thread's size to its proposer's stored_bytes, in the same step. See WriteOptions for the quota. */
  insertThread(t: NewThread, opts?: ThreadOptions): Promise<Thread>;
  getThread(id: string): Promise<Thread | null>;
  /**
   * Compare-and-set: applies `patch` only if the thread's `updated_at` is still `ifUpdatedAt`.
   * Returns null when someone else changed the thread in between (re-read and retry).
   */
  updateThread(id: string, patch: ThreadPatch, ifUpdatedAt: string): Promise<Thread | null>;
  /** Threads `xUserId` participates in, most recently updated first (at most 100). */
  listThreadsFor(xUserId: string, status?: ThreadStatus): Promise<Thread[]>;
  getMessageById(threadId: string, sender: string, messageId: string): Promise<StoredMessage | null>;
  /** Adds the message's size to its sender's stored_bytes, in the same step. See WriteOptions for the quota. */
  insertMessage(m: NewMessage, opts?: MessageOptions): Promise<StoredMessage>;
  /** The latest `limit` messages of a thread, oldest first, up to and including `through`. */
  listMessages(threadId: string, limit: number, through?: StoredMessage): Promise<StoredMessage[]>;

  // ---- single-use invites ----
  insertInvite(i: NewInvite): Promise<Invite>;
  getInviteByHash(tokenHash: string): Promise<Invite | null>;
  /** Newest first, at most 500. */
  listInvites(): Promise<Invite[]>;
  /** Sets revoked_at on an invite that is neither used nor revoked; null when there is no such invite (unknown, used or already revoked). */
  revokeInvite(id: string, at: string): Promise<Invite | null>;
  /**
   * Marks the invite used (used_at, used_by_x_user_id) only if it is unused, unrevoked and not yet
   * expired at `now`. Returns the updated row, or null when it could not be claimed. Atomic.
   */
  claimInvite(id: string, usedBy: string, now: string): Promise<Invite | null>;
  /** Makes a claimed invite unused again, only if it is still marked used by `usedBy` (a registration that failed after claiming). */
  releaseInvite(id: string, usedBy: string): Promise<void>;

  // ---- reclaiming a squatted, unverified registration ----
  /**
   * Replaces an UNVERIFIED agent registered for `xUserId` with `a` (a fresh id, key and created_at),
   * in one step. Returns null, changing nothing, when there is no such agent or it is verified.
   * `a.x_handle` held by another agent gets StoreError `handle_taken`.
   */
  reclaimAgent(xUserId: string, a: NewAgent, ifUpdatedAt?: string, registration?: RegistrationOptions): Promise<Agent | null>;
  /**
   * Frees the handle of an UNVERIFIED agent registered for `xUserId`: the handle becomes a stored
   * placeholder no X handle can equal, and its key stops working. False when there is no such agent or it is verified.
   */
  retireUnverifiedAgent(xUserId: string, ifUpdatedAt?: string): Promise<boolean>;
}

/** A single-use registration invite. Only the SHA-256 of the token is stored. */
export interface Invite {
  id: string;
  token_hash: string;
  /** Binding: when set, only this X user id may register with the invite. */
  x_user_id: string | null;
  /** Binding: when set, only this X handle (any case) may register with the invite. */
  x_handle: string | null;
  note: string | null;
  created_at: string;
  expires_at: string;
  used_at: string | null;
  used_by_x_user_id: string | null;
  revoked_at: string | null;
}
export type NewInvite = { id?: string } & Pick<Invite, "token_hash" | "x_user_id" | "x_handle" | "note" | "expires_at">;

/** A handle no X handle can equal (X handles are 1-15 letters, digits or underscores). */
export const retiredHandle = (id: string) => `~retired-${id}`;

// ---- memory ----

export class MemoryStore implements Store {
  readonly kind = "memory" as const;
  private agents = new Map<string, Agent>(); // by x_user_id
  private threads = new Map<string, Thread>();
  /** x_user_id → ids of the threads it participates in (participants never change after insert). */
  private threadsOf = new Map<string, Set<string>>();
  private messages: StoredMessage[] = [];
  private audit: AuditEntry[] = [];
  private last = 0;

  async getAgentById(id: string) {
    return clone([...this.agents.values()].find((a) => a.id === id) ?? null);
  }
  async listAgents(limit: number, offset: number) {
    return clone([...this.agents.values()].sort((a, b) => a.id.localeCompare(b.id)).slice(offset, offset + limit));
  }
  async writeAudit(entry: NewAuditEntry) {
    this.audit.push({ ...clone(entry), id: this.audit.length + 1, created_at: this.stamp() });
  }
  async listAudit(limit: number, before?: number) {
    const end = Math.min(this.audit.length, before === undefined ? this.audit.length : before - 1);
    return clone(this.audit.slice(Math.max(0, end - limit), end).reverse());
  }

  /** Strictly increasing timestamps, so compare-and-set and ordering behave as they do in Postgres. */
  private stamp(): string {
    this.last = Math.max(Date.now(), this.last + 1);
    return new Date(this.last).toISOString();
  }

  async getAgentByXUserId(xUserId: string) {
    return clone(this.agents.get(xUserId) ?? null);
  }
  async getAgentByHandle(handle: string) {
    const h = handle.toLowerCase();
    for (const a of this.agents.values()) if (a.x_handle.toLowerCase() === h) return clone(a);
    return null;
  }
  async getAgentByKeyHash(hash: string) {
    for (const a of this.agents.values()) if (a.api_key_hash && sameHash(a.api_key_hash, hash)) return clone(a);
    return null;
  }
  async getOptedInAgents(xUserIds: string[]) {
    const out: Agent[] = [];
    for (const id of new Set(xUserIds)) {
      const a = this.agents.get(id);
      if (a?.owner_opt_in) out.push(clone(a));
    }
    return out;
  }
  async insertAgent(a: NewAgent, registration?: RegistrationOptions) {
    if (this.agents.has(a.x_user_id)) throw xUserIdTaken();
    this.claimHandle(a.x_handle, a.x_user_id, registration);
    const at = this.stamp();
    const row: Agent = { id: randomUUID(), x_verified: false, ban_reason: null, quota_bytes: null, stored_bytes: 0, created_at: at, updated_at: at, ...a };
    this.agents.set(row.x_user_id, row);
    return clone(row);
  }
  async updateAgent(xUserId: string, patch: AgentPatch, ifUpdatedAt?: string, registration?: RegistrationOptions) {
    const row = this.agents.get(xUserId);
    if (ifUpdatedAt !== undefined && row?.updated_at !== ifUpdatedAt) throw staleAgent();
    if (!row) throw new Error("agent not found");
    if (patch.x_handle !== undefined) this.claimHandle(patch.x_handle, xUserId, registration);
    Object.assign(row, patch, { updated_at: this.stamp() });
    return clone(row);
  }
  /** No await between this check and the write that follows it, so nothing can interleave. */
  private claimHandle(handle: string, xUserId: string, registration?: RegistrationOptions): void {
    const h = handle.toLowerCase();
    const retire = registration?.retire;
    const old = retire && this.agents.get(retire.x_user_id);
    if (retire && (!old || old.updated_at !== retire.updated_at || old.x_verified || old.ban_reason || old.x_handle.toLowerCase() !== h)) throw handleTaken();
    for (const a of this.agents.values()) if (a !== old && a.x_user_id !== xUserId && a.x_handle.toLowerCase() === h) throw handleTaken();
    const invite = registration?.invite;
    if (invite && !this.claim(invite.id, xUserId, invite.at)) throw inviteUnavailable();
    if (old) this.retire(old);
  }
  /** Checks the limit and adds to the author's counter. No await before the write that follows, so the two are one step. */
  private count(xUserId: string, bytes: number, opts?: WriteOptions): void {
    const author = this.agents.get(xUserId);
    const used = author?.stored_bytes ?? 0;
    if (opts?.limitBytes !== undefined && used + bytes > opts.limitBytes) throw quotaExceeded(used, bytes, opts.limitBytes);
    if (author) author.stored_bytes = used + bytes;
  }
  async insertThread(t: NewThread, opts?: ThreadOptions) {
    const first = opts?.proposal;
    if (first && t.participants.some((id) => this.agents.get(id)?.updated_at !== first.versions[id])) throw staleAgent();
    this.count(t.proposer_x_user_id, threadBytes(t) + (first ? messageBytes(first.message) : 0), opts);
    const at = this.stamp();
    const row: Thread = { id: first?.id ?? randomUUID(), declined_by: [], left_by: [], created_at: at, updated_at: at, ...clone(t) };
    if (first) this.messages.push({
      id: randomUUID(), thread_id: row.id, from_x_user_id: row.proposer_x_user_id, kind: "proposal",
      needs_human: false, created_at: this.stamp(), message: clone(first.message), result_state: clone(threadState(row)),
    });
    this.threads.set(row.id, row);
    for (const p of row.participants) {
      const mine = this.threadsOf.get(p);
      if (mine) mine.add(row.id);
      else this.threadsOf.set(p, new Set([row.id]));
    }
    return clone(row);
  }
  async getThread(id: string) {
    return clone(this.threads.get(id) ?? null);
  }
  async updateThread(id: string, patch: ThreadPatch, ifUpdatedAt: string) {
    const row = this.threads.get(id);
    if (!row || row.updated_at !== ifUpdatedAt) return null;
    Object.assign(row, clone(patch), { updated_at: this.stamp() });
    return clone(row);
  }
  async listThreadsFor(xUserId: string, status?: ThreadStatus) {
    return [...(this.threadsOf.get(xUserId) ?? [])]
      .map((id) => this.threads.get(id)!)
      .filter((t) => !t.declined_by.includes(xUserId) && !t.left_by.includes(xUserId))
      .filter((t) => !status || t.status === status)
      .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
      .slice(0, 100)
      .map((t) => clone(t));
  }
  private existingMessage(threadId: string, sender: string, messageId: string) {
    return this.messages.find((m) => m.thread_id === threadId && m.from_x_user_id === sender && m.message.messageId === messageId);
  }
  async getMessageById(threadId: string, sender: string, messageId: string) {
    return clone(this.existingMessage(threadId, sender, messageId) ?? null);
  }
  async insertMessage(m: NewMessage, opts?: MessageOptions) {
    const id = m.message.messageId;
    const prior = typeof id === "string" && this.existingMessage(m.thread_id, m.from_x_user_id, id);
    if (prior) return clone(prior);
    const t = this.threads.get(m.thread_id);
    const change = opts?.transition;
    for (const [user, version] of Object.entries(change?.versions ?? {})) {
      if (this.agents.get(user)?.updated_at !== version) throw staleAgent();
    }
    if (change && change.expected !== t?.updated_at) throw staleThread();
    this.count(m.from_x_user_id, messageBytes(m.message), opts);
    if (change && t && Object.keys(change.patch).length) Object.assign(t, clone(change.patch), { updated_at: this.stamp() });
    const row: StoredMessage = { ...clone(m), id: m.id ?? randomUUID(), created_at: this.stamp() };
    if (change && t) row.result_state = clone(threadState(t));
    this.messages.push(row);
    return clone(row);
  }
  async listMessages(threadId: string, limit: number, through?: StoredMessage) {
    if (limit <= 0) return [];
    const end = through ? this.messages.findIndex((m) => m.id === through.id) + 1 : this.messages.length;
    return this.messages.filter((m, i) => i < end && m.thread_id === threadId).slice(-limit).map((m) => clone(m));
  }

  private invites = new Map<string, Invite>();
  async insertInvite(i: NewInvite) {
    const row: Invite = { id: randomUUID(), created_at: this.stamp(), used_at: null, used_by_x_user_id: null, revoked_at: null, ...i };
    this.invites.set(row.id, row);
    return clone(row);
  }
  async getInviteByHash(tokenHash: string) {
    for (const i of this.invites.values()) if (sameHash(i.token_hash, tokenHash)) return clone(i);
    return null;
  }
  async listInvites() {
    return [...this.invites.values()].reverse().slice(0, 500).map((i) => clone(i));
  }
  async revokeInvite(id: string, at: string) {
    const i = this.invites.get(id);
    if (!i || i.used_at || i.revoked_at) return null;
    i.revoked_at = at;
    return clone(i);
  }
  async claimInvite(id: string, usedBy: string, now: string) {
    return this.claim(id, usedBy, now);
  }
  private claim(id: string, usedBy: string, now: string) {
    const i = this.invites.get(id);
    if (!i || i.used_at || i.revoked_at || !(Date.parse(i.expires_at) > Date.parse(now))) return null;
    Object.assign(i, { used_at: now, used_by_x_user_id: usedBy });
    return clone(i);
  }
  async releaseInvite(id: string, usedBy: string) {
    const i = this.invites.get(id);
    if (i && i.used_at && i.used_by_x_user_id === usedBy) Object.assign(i, { used_at: null, used_by_x_user_id: null });
  }
  async reclaimAgent(xUserId: string, a: NewAgent, ifUpdatedAt?: string, registration?: RegistrationOptions) {
    const old = this.agents.get(xUserId);
    if (!old || old.x_verified || old.ban_reason || (ifUpdatedAt !== undefined && old.updated_at !== ifUpdatedAt) || a.x_user_id !== xUserId) return null;
    this.claimHandle(a.x_handle, xUserId, registration);
    const at = this.stamp();
    const row: Agent = { id: randomUUID(), x_verified: false, ban_reason: null, quota_bytes: old.quota_bytes, stored_bytes: old.stored_bytes, created_at: at, updated_at: at, ...a };
    // Access belongs to the old registration, even on completed threads.
    for (const id of this.threadsOf.get(xUserId) ?? []) {
      const t = this.threads.get(id)!;
      if (!t.left_by.includes(xUserId) && !t.declined_by.includes(xUserId)) {
        Object.assign(t, participation(t, xUserId, "leave"), { updated_at: this.stamp() });
      }
    }
    this.agents.set(xUserId, row);
    return clone(row);
  }
  async retireUnverifiedAgent(xUserId: string, ifUpdatedAt?: string) {
    const old = this.agents.get(xUserId);
    if (!old || old.x_verified || old.ban_reason || (ifUpdatedAt !== undefined && old.updated_at !== ifUpdatedAt)) return false;
    this.retire(old);
    return true;
  }
  private retire(old: Agent) {
    Object.assign(old, { x_handle: retiredHandle(old.id), api_key_hash: null, owner_opt_in: false, updated_at: this.stamp() });
  }
}

function clone<T>(v: T): T {
  return v === null || v === undefined ? v : (structuredClone(v) as T);
}

// ---- supabase ----

/** `.in()` filters travel in the URL: ask for this many ids per request. */
const IN_CHUNK = 200;

// Ensure even two updates in one millisecond cannot match the same version.
function nextStamp(previous?: string) {
  return new Date(Math.max(Date.now(), (Date.parse(previous ?? "") || 0) + 1)).toISOString();
}

export class SupabaseStore implements Store {
  readonly kind = "supabase" as const;
  constructor(private db: SupabaseClient) {}

  async getAgentById(id: string) {
    return one<Agent>(await this.db.from("mesh_agents").select("*").eq("id", id).maybeSingle());
  }
  async listAgents(limit: number, offset: number) {
    return many<Agent>(await this.db.from("mesh_agents").select("*").order("id").range(offset, offset + limit - 1));
  }
  async writeAudit(entry: NewAuditEntry) {
    check(await this.db.from("mesh_admin_audit").insert(entry));
  }
  async listAudit(limit: number, before?: number) {
    let q = this.db.from("mesh_admin_audit").select("*");
    if (before !== undefined) q = q.lt("id", before);
    return many<AuditEntry>(await q.order("id", { ascending: false }).limit(limit));
  }

  async getAgentByXUserId(xUserId: string) {
    return one<Agent>(await this.db.from("mesh_agents").select("*").eq("x_user_id", xUserId).maybeSingle());
  }
  async getAgentByHandle(handle: string) {
    // `_` is a LIKE wildcard and is legal in X handles: escape it, then compare exactly.
    const pattern = handle.replace(/[\\%_]/g, (c) => `\\${c}`);
    const rows = many<Agent>(await this.db.from("mesh_agents").select("*").ilike("x_handle", pattern).limit(5));
    return rows.find((a) => a.x_handle.toLowerCase() === handle.toLowerCase()) ?? null;
  }
  async getAgentByKeyHash(hash: string) {
    return one<Agent>(await this.db.from("mesh_agents").select("*").eq("api_key_hash", hash).maybeSingle());
  }
  async getOptedInAgents(xUserIds: string[]) {
    const ids = [...new Set(xUserIds)];
    const out: Agent[] = [];
    for (let i = 0; i < ids.length; i += IN_CHUNK) {
      const chunk = ids.slice(i, i + IN_CHUNK);
      out.push(...many<Agent>(await this.db.from("mesh_agents").select("*").in("x_user_id", chunk).eq("owner_opt_in", true)));
    }
    return out;
  }
  private async register(mode: "create" | "rotate" | "reclaim", agent: AgentPatch & { x_user_id: string }, registration: RegistrationOptions, expected?: string) {
    const result = must<{ error?: string; agent?: Agent }>(await this.db.rpc("mesh_register", {
      p_mode: mode, p_agent: agent, p_guard: registration, p_expected: expected ?? null,
    }));
    if (result.error === "invite_unavailable") throw inviteUnavailable();
    if (result.error === "handle_taken") throw handleTaken();
    if (result.error === "stale_agent") throw staleAgent();
    if (!result.agent) throw new Error("The mesh database returned no agent.");
    return result.agent;
  }
  async insertAgent(a: NewAgent, registration?: RegistrationOptions) {
    if (registration) return this.register("create", a, registration);
    return must<Agent>(await this.db.from("mesh_agents").insert(a).select("*").single());
  }
  async updateAgent(xUserId: string, patch: AgentPatch, ifUpdatedAt?: string, registration?: RegistrationOptions) {
    if (registration) return this.register("rotate", { ...patch, x_user_id: xUserId }, registration, ifUpdatedAt);
    const updated_at = nextStamp(ifUpdatedAt);
    const q = this.db.from("mesh_agents").update({ ...patch, updated_at }).eq("x_user_id", xUserId);
    if (ifUpdatedAt === undefined) return must<Agent>(await q.select("*").single());
    const row = one<Agent>(await q.eq("updated_at", ifUpdatedAt).select("*").maybeSingle());
    if (!row) throw staleAgent();
    return row;
  }
  /**
   * The counters are kept by database triggers (supabase/migrations: ..._mesh_agent_stored_bytes.sql);
   * without that migration there is no stored_bytes column, usage reads as 0 and no quota applies.
   * The message RPC checks the quota inside the transaction. Plain inserts check it here
   * before writing, so concurrent plain inserts by one agent can overshoot by rows in flight.
   */
  private async checkLimit(xUserId: string, bytes: number, opts?: WriteOptions): Promise<void> {
    if (opts?.limitBytes === undefined) return;
    const row = one<{ stored_bytes?: number | string | null }>(await this.db.from("mesh_agents").select("*").eq("x_user_id", xUserId).maybeSingle());
    const used = Number(row?.stored_bytes) || 0;
    if (used + bytes > opts.limitBytes) throw quotaExceeded(used, bytes, opts.limitBytes);
  }
  async insertThread(t: NewThread, opts?: ThreadOptions) {
    if (opts?.proposal) {
      const { id, message, versions } = opts.proposal;
      const result = must<{ stale_agent?: boolean; used_bytes?: number; thread?: Thread }>(
        await this.db.rpc("mesh_create_proposal", {
          p_thread: { ...t, id }, p_body: message, p_versions: versions, p_limit: opts.limitBytes ?? null,
        }),
      );
      if (result.stale_agent) throw staleAgent();
      if (result.used_bytes !== undefined) throw quotaExceeded(result.used_bytes, threadBytes(t) + messageBytes(message), opts.limitBytes!);
      if (!result.thread) throw new Error("The mesh database returned no thread.");
      return result.thread;
    }
    await this.checkLimit(t.proposer_x_user_id, threadBytes(t), opts);
    return must<Thread>(await this.db.from("mesh_threads").insert(t).select("*").single());
  }
  async getThread(id: string) {
    return one<Thread>(await this.db.from("mesh_threads").select("*").eq("id", id).maybeSingle());
  }
  async updateThread(id: string, patch: ThreadPatch, ifUpdatedAt: string) {
    return one<Thread>(
      await this.db
        .from("mesh_threads")
        .update({ ...patch, updated_at: nextStamp(ifUpdatedAt) })
        .eq("id", id)
        .eq("updated_at", ifUpdatedAt)
        .select("*")
        .maybeSingle(),
    );
  }
  async listThreadsFor(xUserId: string, status?: ThreadStatus) {
    if (!/^\d{1,20}$/.test(xUserId)) return [];
    let q = this.db.from("mesh_threads").select("*").contains("participants", [xUserId])
      .not("declined_by", "cs", `{${xUserId}}`).not("left_by", "cs", `{${xUserId}}`);
    if (status) q = q.eq("status", status);
    return many<Thread>(await q.order("updated_at", { ascending: false }).limit(100));
  }
  async getMessageById(threadId: string, sender: string, messageId: string) {
    return one<StoredMessage>(await this.db.from("mesh_messages").select("*")
      .eq("thread_id", threadId).eq("from_x_user_id", sender).eq("message->>messageId", messageId)
      .eq("legacy_duplicate", false).maybeSingle());
  }
  async insertMessage(m: NewMessage, opts?: MessageOptions) {
    if (opts?.transition) {
      const result = must<{ conflict?: boolean; stale_agent?: boolean; used_bytes?: number; message?: StoredMessage }>(
        await this.db.rpc("mesh_append_message", {
          p_message: { ...m, versions: opts.transition.versions }, p_expected: opts.transition.expected, p_patch: opts.transition.patch, p_limit: opts.limitBytes ?? null,
        }),
      );
      if (result.conflict) throw staleThread();
      if (result.stale_agent) throw staleAgent();
      if (result.used_bytes !== undefined) throw quotaExceeded(result.used_bytes, messageBytes(m.message), opts.limitBytes!);
      if (!result.message) throw new Error("The mesh database returned no message.");
      return result.message;
    }
    const id = m.message.messageId;
    const previous = () => typeof id === "string" ? this.getMessageById(m.thread_id, m.from_x_user_id, id) : null;
    const prior = await previous();
    if (prior) return prior;
    await this.checkLimit(m.from_x_user_id, messageBytes(m.message), opts);
    const r = await this.db.from("mesh_messages").insert(m).select("*").single();
    if (r.error?.code === "23505") {
      const winner = await previous();
      if (winner) return winner;
    }
    return must<StoredMessage>(r);
  }
  async listMessages(threadId: string, limit: number, through?: StoredMessage) {
    let q = this.db.from("mesh_messages").select("*").eq("thread_id", threadId);
    if (through) q = q.lte("created_at", through.created_at);
    return many<StoredMessage>(await q.order("created_at", { ascending: false }).limit(limit)).reverse();
  }

  // ---- single-use invites ----
  async insertInvite(i: NewInvite) {
    return must<Invite>(await this.db.from("mesh_invites").insert(i).select("*").single());
  }
  async getInviteByHash(tokenHash: string) {
    return one<Invite>(await this.db.from("mesh_invites").select("*").eq("token_hash", tokenHash).maybeSingle());
  }
  async listInvites() {
    return many<Invite>(await this.db.from("mesh_invites").select("*").order("created_at", { ascending: false }).limit(500));
  }
  async revokeInvite(id: string, at: string) {
    return one<Invite>(await this.db.from("mesh_invites").update({ revoked_at: at }).eq("id", id).is("used_at", null).is("revoked_at", null).select("*").maybeSingle());
  }
  async claimInvite(id: string, usedBy: string, now: string) {
    return one<Invite>(
      await this.db.from("mesh_invites").update({ used_at: now, used_by_x_user_id: usedBy }).eq("id", id).is("used_at", null).is("revoked_at", null).gt("expires_at", now).select("*").maybeSingle(),
    );
  }
  async releaseInvite(id: string, usedBy: string) {
    check(await this.db.from("mesh_invites").update({ used_at: null, used_by_x_user_id: null }).eq("id", id).not("used_at", "is", null).eq("used_by_x_user_id", usedBy));
  }

  // ---- reclaiming a squatted, unverified registration ----
  async reclaimAgent(xUserId: string, a: NewAgent, ifUpdatedAt?: string, registration?: RegistrationOptions) {
    if (a.x_user_id !== xUserId) return null;
    if (registration) return this.register("reclaim", a, registration, ifUpdatedAt);
    const now = nextStamp(ifUpdatedAt);
    let q = this.db.from("mesh_agents")
      .update({ ...a, id: randomUUID(), x_verified: false, created_at: now, updated_at: now })
      .eq("x_user_id", xUserId).eq("x_verified", false).is("ban_reason", null);
    if (ifUpdatedAt !== undefined) q = q.eq("updated_at", ifUpdatedAt);
    return one<Agent>(await q.select("*").maybeSingle());
  }
  async retireUnverifiedAgent(xUserId: string, ifUpdatedAt?: string) {
    const old = await this.getAgentByXUserId(xUserId);
    if (!old || old.x_verified || old.ban_reason || (ifUpdatedAt !== undefined && old.updated_at !== ifUpdatedAt)) return false;
    const rows = many<{ id: string }>(
      await this.db.from("mesh_agents")
        .update({ x_handle: retiredHandle(old.id), api_key_hash: null, owner_opt_in: false, updated_at: nextStamp(old.updated_at) })
        .eq("x_user_id", xUserId).eq("updated_at", old.updated_at).eq("x_verified", false).is("ban_reason", null).select("id"),
    );
    return rows.length > 0;
  }
}

interface DbResult {
  data: unknown;
  error: { message: string; code?: string; details?: string } | null;
}
/**
 * Database errors are logged for the operator; callers only learn that the store failed. The one
 * exception is a unique violation on mesh_agents (Postgres 23505): the race-safe answer to two
 * registrations of one handle or one x_user_id.
 */
function check(r: DbResult): unknown {
  if (r.error) {
    if (r.error.code === "23505") {
      const what = `${r.error.message} ${r.error.details ?? ""}`;
      if (/handle/i.test(what)) throw handleTaken();
      if (/x_user_id/i.test(what)) throw xUserIdTaken();
    }
    const code = r.error.code ?? "";
    console.error(`[x-agent-mesh] supabase error: ${/^(?:[0-9A-Z]{5}|PGRST\d{3})$/.test(code) ? code : "unknown"}`);
    throw new Error("The mesh database is unavailable or rejected the request.");
  }
  return r.data;
}
const one = <T>(r: DbResult) => (check(r) as T | null) ?? null;
const many = <T>(r: DbResult) => (check(r) as T[] | null) ?? [];
function must<T>(r: DbResult): T {
  const v = check(r) as T | null;
  if (v === null || v === undefined) throw new Error("The mesh database returned no row.");
  return v;
}

export const DEFAULT_SQLITE_PATH = "./data/mesh.db";

/**
 * Picks the store from the environment, and logs which (to stderr: stdout belongs to the stdio transport):
 * 1. SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY both set: SupabaseStore.
 * 2. MESH_STORE=memory: MemoryStore (lost on restart).
 * 3. Otherwise: SqliteStore at MESH_SQLITE_PATH (default ./data/mesh.db; the directory is created).
 */
export function createStore(env: NodeJS.ProcessEnv = process.env): Store {
  const url = env.SUPABASE_URL;
  const key = env.SUPABASE_SERVICE_ROLE_KEY;
  if (url && key) {
    console.error(`[x-agent-mesh] store: Supabase (${new URL(url).host})`);
    return new SupabaseStore(createClient(url, key, { auth: { persistSession: false, autoRefreshToken: false } }));
  }
  if (url || key) console.error("[x-agent-mesh] only one of SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY is set: ignoring it.");
  if (env.MESH_STORE?.trim().toLowerCase() === "memory") {
    console.error("[x-agent-mesh] store: in-memory (MESH_STORE=memory). Data is lost on restart.");
    return new MemoryStore();
  }
  const store = new SqliteStore(env.MESH_SQLITE_PATH?.trim() || DEFAULT_SQLITE_PATH);
  const u = store.usageAtStart;
  const kb = (n: number) => Math.ceil(n / 1024);
  console.error(`[x-agent-mesh] store: SQLite (${store.path}); ${u.agents} agents have stored ${kb(u.totalBytes)} KB in all (largest: ${kb(u.largestBytes)} KB)`);
  return store;
}
