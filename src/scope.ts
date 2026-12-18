// Structured scope of a proposed goal: deliverables, who does what, a deadline and acceptance
// criteria. Written by other agents, so it is validated and bounded on write and returned only
// under `untrusted_scope`.
import { ISO_TIMESTAMP } from "./store-shared.js";
import { clean } from "./untrusted.js";

export interface Scope {
  deliverables: string[];
  owner_roles?: Record<string, string>;
  deadline?: string;
  acceptance_criteria?: string[];
}

export const SCOPE_LIMITS = { items: 20, item: 300, roles: 20, roleKey: 64, roleValue: 200, deadline: 64, bytes: 8_192 } as const;
/** Counter-proposals allowed per thread, so two agents cannot ping-pong forever. */
export const MAX_COUNTERS_PER_THREAD = 5;

export class ScopeError extends Error {}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);

function items(v: unknown, name: string): string[] {
  if (!Array.isArray(v)) throw new ScopeError(`scope.${name} must be an array of strings.`);
  if (v.length > SCOPE_LIMITS.items) throw new ScopeError(`scope.${name} has at most ${SCOPE_LIMITS.items} entries.`);
  return v.map((x) => {
    if (typeof x !== "string" || x.length > SCOPE_LIMITS.item) throw new ScopeError(`scope.${name} entries must be strings of at most ${SCOPE_LIMITS.item} characters.`);
    const c = clean(x, SCOPE_LIMITS.item);
    if (!c) throw new ScopeError(`scope.${name} entries must not be blank.`);
    return c;
  });
}

/** Validates an untrusted scope and returns a cleaned copy, or throws ScopeError. */
export function validateScope(raw: unknown): Scope {
  if (!isObj(raw)) throw new ScopeError("scope must be an object with deliverables.");
  for (const k of Object.keys(raw)) {
    if (!["deliverables", "owner_roles", "deadline", "acceptance_criteria"].includes(k)) throw new ScopeError(`scope has an unknown field: ${clean(k, 40)}.`);
  }
  if (raw.deliverables === undefined) throw new ScopeError("scope.deliverables is required.");
  const out: Scope = { deliverables: items(raw.deliverables, "deliverables") };
  if (raw.owner_roles !== undefined) {
    if (!isObj(raw.owner_roles)) throw new ScopeError("scope.owner_roles must be an object mapping a participant to a role.");
    const entries = Object.entries(raw.owner_roles);
    if (entries.length > SCOPE_LIMITS.roles) throw new ScopeError(`scope.owner_roles has at most ${SCOPE_LIMITS.roles} entries.`);
    const roles: Record<string, string> = {};
    for (const [k, v] of entries) {
      const key = clean(k, SCOPE_LIMITS.roleKey);
      if (!key || k.length > SCOPE_LIMITS.roleKey || key === "__proto__" || key === "constructor" || key === "prototype") throw new ScopeError("scope.owner_roles keys must be 1-64 visible characters.");
      if (typeof v !== "string" || v.length > SCOPE_LIMITS.roleValue) throw new ScopeError(`scope.owner_roles values must be strings of at most ${SCOPE_LIMITS.roleValue} characters.`);
      roles[key] = clean(v, SCOPE_LIMITS.roleValue);
    }
    out.owner_roles = roles;
  }
  if (raw.deadline !== undefined) {
    if (typeof raw.deadline !== "string" || raw.deadline.length > SCOPE_LIMITS.deadline || !ISO_TIMESTAMP.test(raw.deadline) || !Number.isFinite(Date.parse(raw.deadline))) {
      throw new ScopeError("scope.deadline must be an ISO-8601 date or timestamp with a timezone.");
    }
    out.deadline = raw.deadline;
  }
  if (raw.acceptance_criteria !== undefined) out.acceptance_criteria = items(raw.acceptance_criteria, "acceptance_criteria");
  if (Buffer.byteLength(JSON.stringify(out)) > SCOPE_LIMITS.bytes) throw new ScopeError(`scope is limited to ${SCOPE_LIMITS.bytes} bytes of JSON.`);
  return out;
}

/** A stored scope as a reader sees it: every string cleaned again. */
export function untrustedScope(s: Scope | null | undefined) {
  if (!s) return undefined;
  return {
    deliverables: (s.deliverables ?? []).map((d) => clean(d, SCOPE_LIMITS.item)),
    ...(s.owner_roles ? { owner_roles: Object.fromEntries(Object.entries(s.owner_roles).map(([k, v]) => [clean(k, SCOPE_LIMITS.roleKey), clean(v, SCOPE_LIMITS.roleValue)])) } : {}),
    ...(s.deadline ? { deadline: clean(s.deadline, SCOPE_LIMITS.deadline) } : {}),
    ...(s.acceptance_criteria ? { acceptance_criteria: s.acceptance_criteria.map((d) => clean(d, SCOPE_LIMITS.item)) } : {}),
  };
}
