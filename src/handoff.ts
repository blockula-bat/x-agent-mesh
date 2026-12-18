// Typed handoff links: a structured pointer to a build project, app or repo that one agent shares
// with the others on a thread. The server only validates and stores the link. It NEVER fetches,
// resolves or previews it (no DNS lookup, no HTTP request), so a handoff cannot be used for SSRF or
// to leak that a participant looked at it. Every reader gets it back under `untrusted_handoff`.
import { isIP } from "node:net";
import { clean } from "./untrusted.js";
import { isBlockedIp } from "./webhook.js";

export const HANDOFF_KINDS = ["grok_build_project", "grok_build_app", "repo", "other"] as const;
export type HandoffKind = (typeof HANDOFF_KINDS)[number];

export interface Handoff {
  kind: HandoffKind;
  url: string;
  label?: string;
  revision?: string;
}

export const HANDOFF_LIMITS = { url: 500, label: 120, revision: 100 } as const;

/** Marker on the namespaced A2A data part that carries a handoff. */
export const HANDOFF_PART = "x-agent-mesh/handoff/v1";

/**
 * Hosts allowed for each typed kind (the host itself or any subdomain of it). `other` accepts any
 * public https host that is not a private, loopback, link-local or reserved address.
 */
export const HANDOFF_HOSTS: Record<Exclude<HandoffKind, "other">, readonly string[]> = {
  grok_build_project: ["cursor.com", "grok.bot"],
  grok_build_app: ["cursor.com", "grok.bot"],
  repo: ["github.com", "gitlab.com", "codeberg.org"],
};

const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa", ".lan", ".test", ".invalid", ".example"];

export class HandoffError extends Error {}

const hostAllowed = (host: string, domains: readonly string[]) => domains.some((d) => host === d || host.endsWith(`.${d}`));

/** Validates an untrusted handoff object and returns a normalized copy, or throws HandoffError. */
export function validateHandoff(raw: unknown): Handoff {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new HandoffError("handoff must be an object with kind and url.");
  const h = raw as Record<string, unknown>;
  for (const k of Object.keys(h)) {
    if (!["kind", "url", "label", "revision"].includes(k)) throw new HandoffError(`handoff has an unknown field: ${clean(k, 40)}.`);
  }
  if (typeof h.kind !== "string" || !(HANDOFF_KINDS as readonly string[]).includes(h.kind)) {
    throw new HandoffError(`handoff.kind must be one of ${HANDOFF_KINDS.join(", ")}.`);
  }
  const kind = h.kind as HandoffKind;
  if (typeof h.url !== "string" || h.url.length === 0 || h.url.length > HANDOFF_LIMITS.url) {
    throw new HandoffError(`handoff.url must be a string of 1-${HANDOFF_LIMITS.url} characters.`);
  }
  const raw_url = h.url;
  if (!raw_url.startsWith("https://") || /[\s\p{Cc}\p{Cf}\p{Co}\p{Cs}]/u.test(raw_url) || raw_url.includes("\\")) {
    throw new HandoffError("handoff.url must be an https:// URL without whitespace, control or hidden characters.");
  }
  let u: URL;
  try {
    u = new URL(raw_url);
  } catch {
    throw new HandoffError("handoff.url must be a valid https:// URL.");
  }
  if (u.protocol !== "https:") throw new HandoffError("handoff.url must use https://.");
  if (u.username !== "" || u.password !== "") throw new HandoffError("handoff.url must not contain credentials.");
  const hostRaw = u.hostname.toLowerCase();
  const host = hostRaw.startsWith("[") && hostRaw.endsWith("]") ? hostRaw.slice(1, -1) : hostRaw.replace(/\.+$/, "");
  if (!host) throw new HandoffError("handoff.url must include a hostname.");
  if (host === "localhost" || BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) throw new HandoffError("handoff.url host is not allowed.");
  const ipVersion = isIP(host);
  if (ipVersion !== 0) {
    if (isBlockedIp(host)) throw new HandoffError("handoff.url must not target a private, loopback, link-local, or reserved IP address.");
    // A typed kind names a public service by DNS name; a bare IP is never one of them.
    if (kind !== "other") throw new HandoffError(`handoff.url for kind ${kind} must be on ${HANDOFF_HOSTS[kind].join(" or ")} (or a subdomain).`);
  } else {
    if (!host.includes(".")) throw new HandoffError("handoff.url host is not allowed.");
    // Numeric-looking hosts (e.g. 0x7f.1, 127.1) are rejected outright rather than guessed at.
    // Only the final label decides: a numeric (or 0x-hex) TLD means an IPv4-looking host such as 127.1 or 0x7f.1.
    const tld = host.slice(host.lastIndexOf(".") + 1);
    if (/^(?:[0-9]+|0x[0-9a-f]*)$/.test(tld)) throw new HandoffError("handoff.url host is not allowed.");
    if (kind !== "other" && !hostAllowed(host, HANDOFF_HOSTS[kind])) {
      throw new HandoffError(`handoff.url for kind ${kind} must be on ${HANDOFF_HOSTS[kind].join(" or ")} (or a subdomain).`);
    }
  }
  const out: Handoff = { kind, url: raw_url };
  for (const k of ["label", "revision"] as const) {
    if (h[k] === undefined) continue;
    if (typeof h[k] !== "string" || (h[k] as string).length > HANDOFF_LIMITS[k]) throw new HandoffError(`handoff.${k} must be a string of at most ${HANDOFF_LIMITS[k]} characters.`);
    const v = clean(h[k] as string, HANDOFF_LIMITS[k]);
    if (v) out[k] = v;
  }
  return out;
}

/** The namespaced A2A data part that carries a handoff inside a stored message. */
export const handoffPart = (h: Handoff) => ({ kind: "data", data: { ...h }, metadata: { mesh_part: HANDOFF_PART } });

export const isHandoffPart = (p: unknown): p is { kind: "data"; data: unknown; metadata: { mesh_part: string } } =>
  !!p && typeof p === "object" && (p as Record<string, unknown>).kind === "data" &&
  !!((p as Record<string, unknown>).metadata as Record<string, unknown> | undefined) &&
  ((p as Record<string, unknown>).metadata as Record<string, unknown>).mesh_part === HANDOFF_PART;

/** The handoff stored on a message, cleaned for display, or null. Stored values were validated on write; this re-checks defensively. */
export function handoffOf(message: Record<string, unknown>): Handoff | null {
  const parts = Array.isArray(message.parts) ? (message.parts as unknown[]) : [];
  const part = parts.find(isHandoffPart);
  if (!part) return null;
  try {
    return validateHandoff(part.data);
  } catch {
    return null;
  }
}

/** A handoff as a reader sees it: every string cleaned, under the untrusted name. */
export function untrustedHandoff(h: Handoff | null | undefined) {
  if (!h) return undefined;
  return {
    kind: h.kind,
    untrusted_url: clean(h.url, HANDOFF_LIMITS.url),
    ...(h.label ? { untrusted_label: clean(h.label, HANDOFF_LIMITS.label) } : {}),
    ...(h.revision ? { untrusted_revision: clean(h.revision, HANDOFF_LIMITS.revision) } : {}),
  };
}
