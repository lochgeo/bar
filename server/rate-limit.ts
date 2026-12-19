export interface RateLimitRule {
  /** Maximum burst size. */
  capacity: number;
  /** Time in milliseconds to refill an empty bucket to full capacity. */
  windowMs: number;
}

export type RateLimitGroup = 'create' | 'meta' | 'prepare' | 'burn';

export type RateLimitResult =
  | { allowed: true }
  | { allowed: false; retryAfterSeconds: number };

interface Bucket {
  tokens: number;
  updatedAt: number;
}

/**
 * Small in-memory token-bucket limiter. It intentionally does not persist:
 * restarting BAR resets counters, and multi-instance deployments should rate
 * limit at the edge as well.
 */
export class RateLimiter {
  private readonly rules: Record<RateLimitGroup, RateLimitRule>;
  private readonly buckets = new Map<string, Bucket>();

  constructor(rules: Record<RateLimitGroup, RateLimitRule>) {
    this.rules = rules;
  }

  consume(group: RateLimitGroup, clientKey: string, nowMs: number): RateLimitResult {
    const rule = this.rules[group];
    const key = `${group}:${clientKey}`;
    const refillPerMs = rule.capacity / rule.windowMs;
    const existing = this.buckets.get(key);

    let tokens = rule.capacity;
    if (existing) {
      const elapsed = Math.max(0, nowMs - existing.updatedAt);
      tokens = Math.min(rule.capacity, existing.tokens + elapsed * refillPerMs);
    }

    if (tokens < 1) {
      this.buckets.set(key, { tokens, updatedAt: nowMs });
      this.prune(nowMs);
      const retryAfterSeconds = Math.max(1, Math.ceil((1 - tokens) / refillPerMs / 1000));
      return { allowed: false, retryAfterSeconds };
    }

    this.buckets.set(key, { tokens: tokens - 1, updatedAt: nowMs });
    this.prune(nowMs);
    return { allowed: true };
  }

  private prune(nowMs: number): void {
    if (this.buckets.size < 5000) {
      return;
    }
    const longestWindow = Math.max(...Object.values(this.rules).map((rule) => rule.windowMs));
    for (const [key, bucket] of this.buckets) {
      if (nowMs - bucket.updatedAt > longestWindow) {
        this.buckets.delete(key);
      }
    }
  }
}
