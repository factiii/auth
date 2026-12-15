/**
 * The answer every capped code check gives once its limit is reached. One
 * string, because apps match on it (factiii's sign-in screens show it as is).
 */
export const TOO_MANY_TRIES = 'Too many tries. Wait a few minutes and try again.';

/**
 * A fixed-window counter kept in this process, used only when the app gave no
 * limiter of its own (`emailLogin.rateLimit`). It caps a brute force from one
 * server process; an app running several processes should pass its shared
 * limiter (Redis or the database), since each process here counts on its own.
 */
/**
 * Count one hit against `key`; resolve true while at most `max` hits fell in the
 * last `windowSec` seconds. The shape of `emailLogin.rateLimit`.
 */
export type RateLimit = (key: string, max: number, windowSec: number) => Promise<boolean>;

/** Keys kept before expired windows are swept, so the map cannot grow without bound. */
const SWEEP_AT = 10_000;

export function createMemoryRateLimit(now: () => number = Date.now): RateLimit {
  const windows = new Map<string, { count: number; resetAt: number }>();

  return async (key, max, windowSec) => {
    const at = now();
    if (windows.size >= SWEEP_AT) {
      for (const [k, w] of windows) if (w.resetAt <= at) windows.delete(k);
    }
    const current = windows.get(key);
    if (!current || current.resetAt <= at) {
      windows.set(key, { count: 1, resetAt: at + windowSec * 1000 });
      return max >= 1;
    }
    current.count += 1;
    return current.count <= max;
  };
}
