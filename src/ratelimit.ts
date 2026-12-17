import type { BucketConfig } from "./config.js";

/**
 * Most keys one limiter remembers. A bucket is a short key plus two numbers (roughly 150 bytes), so
 * a full limiter stays under ~2 MB: the server runs several of them on a 256 MB machine.
 */
export const DEFAULT_MAX_KEYS = 10_000;
/** Keys longer than this are cut: a key is an IP address or an id, never something a caller can grow. */
const MAX_KEY_LENGTH = 128;

export interface RateRequest extends BucketConfig {
  scope: string;
  key: string;
  cost: number;
}

export type RateMode = "take" | "peek" | "refund";
export interface RateStore {
  rate(request: RateRequest, now: number, mode: RateMode): Promise<number>;
}

export function request(scope: string, key: string, cfg: BucketConfig, cost = 1): RateRequest {
  return { scope, key: key.slice(0, MAX_KEY_LENGTH), ...cfg, cost: Math.min(Math.max(cost, 0), cfg.capacity) };
}

/** Stateless handle. The store owns the buckets and commits a charge before returning. */
export class StoredLimiter {
  constructor(private store: RateStore, private scope: string, private cfg: BucketConfig, private now: () => number) {}

  take(key: string, cost = 1) {
    return this.store.rate(request(this.scope, key, this.cfg, cost), this.now(), "take");
  }
  peek(key: string, cost = 1) {
    return this.store.rate(request(this.scope, key, this.cfg, cost), this.now(), "peek");
  }
  refund(key: string, cost: number) {
    return this.store.rate(request(this.scope, key, this.cfg, cost), this.now(), "refund");
  }
}

export interface RateBucket {
  tokens: number;
  updated_at: number;
  expires_at: number;
}

/** Shared by the memory and SQLite implementations. */
export function available(cfg: BucketConfig, now: number, tokens: number, at: number) {
  return Math.min(cfg.capacity, tokens + Math.max(0, now - at) / 1000 * cfg.refillPerSec);
}

/** Pure token-bucket step shared by MemoryStore and SqliteStore. */
export function stepBucket(
  req: RateRequest,
  now: number,
  mode: RateMode,
  current?: { tokens: number; updated_at: number },
): { wait: number; next?: RateBucket } {
  const need = req.cost;
  const at = current ? Math.max(now, current.updated_at) : now;
  const tokens = current ? available(req, at, current.tokens, current.updated_at) : req.capacity;
  const waitFor = (rem: number) =>
    req.refillPerSec > 0 ? Math.max(1, Math.ceil((need - rem) / req.refillPerSec)) : 86_400;
  const expires = (rem: number) =>
    req.refillPerSec > 0 ? at + Math.ceil(((req.capacity - rem) / req.refillPerSec) * 1000) : at + 86_400_000;
  if (mode === "peek") {
    return { wait: tokens >= need ? 0 : waitFor(tokens) };
  }
  if (mode === "refund") {
    if (!current) return { wait: 0 };
    const nextTokens = Math.min(req.capacity, tokens + Math.max(0, req.cost));
    return { wait: 0, next: { tokens: nextTokens, updated_at: at, expires_at: expires(nextTokens) } };
  }
  if (tokens >= need) {
    const nextTokens = tokens - need;
    return { wait: 0, next: { tokens: nextTokens, updated_at: at, expires_at: expires(nextTokens) } };
  }
  const wait = waitFor(tokens);
  return { wait, next: current ? { tokens, updated_at: at, expires_at: expires(tokens) } : undefined };
}

export class RateLimiter {
  private buckets = new Map<string, { tokens: number; at: number }>();

  constructor(
    private cfg: BucketConfig,
    private now: () => number = Date.now,
    private maxKeys = DEFAULT_MAX_KEYS,
  ) {}

  /** How many keys are remembered right now (never more than `maxKeys`). */
  get size(): number {
    return this.buckets.size;
  }

  /**
   * Takes `cost` tokens (default one) for `key`. Returns 0 when allowed, otherwise the seconds to
   * wait (>= 1). A cost above the bucket's capacity is charged as the whole bucket, so one oversized
   * request waits for a full bucket instead of being refused forever.
   */
  take(key: string, cost = 1): number {
    if (key.length > MAX_KEY_LENGTH) key = key.slice(0, MAX_KEY_LENGTH);
    const need = Math.min(Math.max(cost, 0), this.cfg.capacity);
    const t = this.now();
    let b = this.buckets.get(key);
    if (!b) {
      if (this.buckets.size >= this.maxKeys) this.sweep(t);
      b = { tokens: this.cfg.capacity, at: t };
      this.buckets.set(key, b);
    } else {
      // A clock that steps backwards must not take tokens away.
      b.tokens = available(this.cfg, t, b.tokens, b.at);
      b.at = t;
    }
    if (b.tokens >= need) {
      b.tokens -= need;
      return 0;
    }
    return Math.max(1, Math.ceil((need - b.tokens) / this.cfg.refillPerSec));
  }

  /** Return a reservation when another writer already paid for this delivery. */
  refund(key: string, cost: number) {
    const b = this.buckets.get(key.slice(0, MAX_KEY_LENGTH));
    if (b) b.tokens = Math.min(this.cfg.capacity, b.tokens + Math.max(0, cost));
  }

  /**
   * What `take(key, cost)` would answer right now, without taking anything or remembering the key.
   * For a charge against two buckets at once: look at both, then take from both or from neither.
   */
  peek(key: string, cost = 1): number {
    if (key.length > MAX_KEY_LENGTH) key = key.slice(0, MAX_KEY_LENGTH);
    const need = Math.min(Math.max(cost, 0), this.cfg.capacity);
    const b = this.buckets.get(key);
    const tokens = b ? available(this.cfg, this.now(), b.tokens, b.at) : this.cfg.capacity;
    return tokens >= need ? 0 : Math.max(1, Math.ceil((need - tokens) / this.cfg.refillPerSec));
  }

  /** Drops buckets that have refilled; if every bucket is still in use, drops the oldest so the map stays bounded. */
  private sweep(t: number) {
    for (const [k, b] of this.buckets) {
      if (b.tokens + ((t - b.at) / 1000) * this.cfg.refillPerSec >= this.cfg.capacity) this.buckets.delete(k);
    }
    if (this.buckets.size >= this.maxKeys) {
      const drop = Math.ceil(this.maxKeys / 10);
      let i = 0;
      for (const k of this.buckets.keys()) {
        if (i++ >= drop) break;
        this.buckets.delete(k);
      }
    }
  }
}
