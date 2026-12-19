import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export type PepperSource = 'env' | 'file' | 'ephemeral';

export interface ScopePepper {
  key: Buffer;
  source: PepperSource;
  filePath?: string;
}

/**
 * Load the server-side pepper used to HMAC recipient IDs before storing them.
 * Prefer BAR_SCOPE_PEPPER in production so database backups and the pepper live
 * in separate places. Without it, a random 32-byte key file is created next to
 * the database and reused on restart.
 */
export function loadScopePepper(dbPath: string, envValue: string | undefined): ScopePepper {
  if (envValue !== undefined && envValue.length > 0) {
    if (envValue.length < 16) {
      throw new Error('BAR_SCOPE_PEPPER must be at least 16 characters. Use a long random value.');
    }
    return {
      key: createHash('sha256').update('bar/v1/scope-pepper|').update(envValue, 'utf8').digest(),
      source: 'env',
    };
  }

  if (dbPath === ':memory:') {
    return { key: randomBytes(32), source: 'ephemeral' };
  }

  const keyPath = join(dirname(resolve(dbPath)), 'scope-pepper.key');
  if (existsSync(keyPath)) {
    const existing = readFileSync(keyPath);
    if (existing.length !== 32) {
      throw new Error(`Scope pepper file ${keyPath} is invalid. Expected exactly 32 bytes.`);
    }
    return { key: existing, source: 'file', filePath: keyPath };
  }

  mkdirSync(dirname(keyPath), { recursive: true });
  const generated = randomBytes(32);
  try {
    writeFileSync(keyPath, generated, { mode: 0o600, flag: 'wx' });
  } catch (error) {
    // Another process may have created it between existsSync and writeFileSync.
    if ((error as NodeJS.ErrnoException).code === 'EEXIST') {
      const existing = readFileSync(keyPath);
      if (existing.length !== 32) {
        throw new Error(`Scope pepper file ${keyPath} is invalid. Expected exactly 32 bytes.`);
      }
      return { key: existing, source: 'file', filePath: keyPath };
    }
    throw error;
  }
  return { key: generated, source: 'file', filePath: keyPath };
}

export interface ServerConfig {
  port: number;
  host: string;
  dbPath: string;
  webDir: string;
  trustProxy: boolean;
  hsts: boolean;
  rateLimitEnabled: boolean;
  cleanupIntervalMs: number;
  pepper: ScopePepper;
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value.trim() === '') {
    return fallback;
  }
  return ['1', 'true', 'yes', 'on'].includes(value.trim().toLowerCase());
}

function parseInteger(value: string | undefined, fallback: number, name: string, min: number, max: number): number {
  if (value === undefined || value.trim() === '') {
    return fallback;
  }
  if (!/^\d+$/.test(value.trim())) {
    throw new Error(`${name} must be an integer.`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`${name} must be between ${min} and ${max}.`);
  }
  return parsed;
}

export function loadServerConfig(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const port = parseInteger(env.PORT ?? env.BAR_PORT, 8787, 'PORT', 1, 65535);
  const host = env.HOST ?? env.BAR_HOST ?? '127.0.0.1';
  const dbPath = env.BAR_DB_PATH ?? 'data/bar.sqlite';
  const webDir = fileURLToPath(new URL('../dist/web', import.meta.url));
  const trustProxy = parseBoolean(env.BAR_TRUST_PROXY ?? env.TRUST_PROXY, false);
  const hsts = parseBoolean(env.BAR_HSTS, false);
  const rateLimitEnabled = parseBoolean(env.BAR_RATE_LIMIT, true);
  const cleanupIntervalMs = parseInteger(
    env.BAR_CLEANUP_INTERVAL_MS,
    60_000,
    'BAR_CLEANUP_INTERVAL_MS',
    0,
    86_400_000,
  );
  const pepper = loadScopePepper(dbPath, env.BAR_SCOPE_PEPPER);

  return {
    port,
    host,
    dbPath,
    webDir,
    trustProxy,
    hsts,
    rateLimitEnabled,
    cleanupIntervalMs,
    pepper,
  };
}
