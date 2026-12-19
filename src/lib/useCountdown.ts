import { useEffect, useState } from 'react';

/**
 * Seconds remaining until `expiresAt`, synced to the server's clock via
 * `serverTime` so a wrong local clock does not confuse the countdown. The
 * server remains the authority: it enforces expiry independently.
 */
export function useCountdown(expiresAt?: string, serverTime?: string): number | null {
  const [remaining, setRemaining] = useState<number | null>(null);

  useEffect(() => {
    if (!expiresAt) {
      setRemaining(null);
      return;
    }
    const targetMs = Date.parse(expiresAt);
    if (!Number.isFinite(targetMs)) {
      setRemaining(null);
      return;
    }

    const parsedServer = serverTime ? Date.parse(serverTime) : Number.NaN;
    const syncedAtLocal = Date.now();
    const syncedRemainingMs = Number.isFinite(parsedServer)
      ? targetMs - parsedServer
      : targetMs - syncedAtLocal;

    const tick = (): void => {
      const elapsed = Date.now() - syncedAtLocal;
      const seconds = Math.ceil((syncedRemainingMs - elapsed) / 1000);
      setRemaining(Math.max(0, seconds));
    };

    tick();
    const timer = window.setInterval(tick, 500);
    return () => window.clearInterval(timer);
  }, [expiresAt, serverTime]);

  return remaining;
}
