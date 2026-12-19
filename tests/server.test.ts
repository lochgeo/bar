import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ID_PATTERN,
  MAX_EXPIRY_SECONDS,
  MAX_JSON_BODY_BYTES,
  MAX_RECIPIENT_IDS,
} from '../shared/constants.ts';
import {
  bytesToB64u,
  computeReadToken,
  decodeSecretText,
  decryptVault,
  deriveVaultMaterial,
  parseB64u,
  parseVaultHeader,
  sealSecret,
  type SealedVault,
} from '../shared/crypto.ts';
import { createBarApp, type BarApp } from '../server/app.ts';
import type { RateLimitGroup, RateLimitRule } from '../server/rate-limit.ts';
import { openStore, type SecretStore } from '../server/store.ts';

const FAST_KDF = { memoryKiB: 19456, iterations: 2, parallelism: 1 };
const PEPPER = new Uint8Array(32).fill(0x5a);
const PASSPHRASE = 'a long example passphrase for tests';
const RECIPIENT_A = 'Alex@Acme.com';
const RECIPIENT_B = 'sam@acme.com';

interface ApiResponse {
  status: number;
  headers: Headers;
  body: any;
}

interface TestServer {
  baseUrl: string;
  store: SecretStore;
  clock: { value: number };
  cleanupExpired: () => number;
  close: () => Promise<void>;
  request: (path: string, init?: RequestInit) => Promise<ApiResponse>;
  post: (path: string, payload: unknown, extraHeaders?: Record<string, string>) => Promise<ApiResponse>;
  create: (sealed: SealedVault, overrides?: CreateOverrides) => Promise<ApiResponse>;
  prepare: (sealed: SealedVault, overrides?: AuthOverrides) => Promise<ApiResponse>;
  burn: (sealed: SealedVault, overrides?: AuthOverrides) => Promise<ApiResponse>;
}

interface CreateOverrides {
  expiresInSeconds?: number;
  recipients?: string[];
}

interface AuthOverrides {
  token?: string;
  recipientId?: string;
}

const openServers: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (openServers.length > 0) {
    const close = openServers.pop();
    await close?.();
  }
});

function makeCreatePayload(
  sealed: SealedVault,
  overrides: CreateOverrides = {},
): Record<string, unknown> {
  return {
    id: sealed.id,
    envelope: sealed.envelope,
    verifier: sealed.verifier,
    tokenHash: sealed.tokenHash,
    expiresInSeconds: overrides.expiresInSeconds ?? 3600,
    recipients: overrides.recipients ?? [],
  };
}

function makeAuthPayload(token: string, recipientId?: string): Record<string, unknown> {
  return recipientId === undefined ? { token } : { token, recipientId };
}

async function startTestServer(options: {
  store?: SecretStore;
  clock?: { value: number };
  rateLimit?: boolean;
  rateLimitRules?: Partial<Record<RateLimitGroup, RateLimitRule>>;
  trustProxy?: boolean;
  hsts?: boolean;
} = {}): Promise<TestServer> {
  const store = options.store ?? openStore(':memory:');
  const clock = options.clock ?? { value: Date.UTC(2026, 5, 1, 12, 0, 0) };
  const app: BarApp = createBarApp({
    store,
    pepper: PEPPER,
    now: () => clock.value,
    rateLimit: options.rateLimit ?? false,
    rateLimitRules: options.rateLimitRules,
    trustProxy: options.trustProxy,
    hsts: options.hsts,
    cleanupIntervalMs: 0,
    logger: { error: () => undefined },
  });

  const server: Server = createServer(app.handler);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${address.port}`;

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) {
      return;
    }
    closed = true;
    app.close();
    await new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
      server.closeAllConnections();
    });
    store.close();
  };
  openServers.push(close);

  const request = async (path: string, init: RequestInit = {}): Promise<ApiResponse> => {
    const response = await fetch(`${baseUrl}${path}`, init);
    const text = await response.text();
    let body: any = null;
    if (text.length > 0) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
    return { status: response.status, headers: response.headers, body };
  };

  const post = (
    path: string,
    payload: unknown,
    extraHeaders: Record<string, string> = {},
  ): Promise<ApiResponse> =>
    request(path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...extraHeaders },
      body: JSON.stringify(payload),
    });

  return {
    baseUrl,
    store,
    clock,
    cleanupExpired: app.cleanupExpired,
    close,
    request,
    post,
    create: (sealed, overrides) => post('/api/secrets', makeCreatePayload(sealed, overrides)),
    prepare: async (sealed, overrides = {}) => {
      const token = overrides.token ?? (await computeReadToken(sealed.key, sealed.id));
      return post(`/api/secrets/${sealed.id}/prepare`, makeAuthPayload(token, overrides.recipientId));
    },
    burn: async (sealed, overrides = {}) => {
      const token = overrides.token ?? (await computeReadToken(sealed.key, sealed.id));
      return post(`/api/secrets/${sealed.id}/burn`, makeAuthPayload(token, overrides.recipientId));
    },
  };
}

describe('secret lifecycle', () => {
  it('creates, prepares without exposing ciphertext, burns once, and deletes the row', async () => {
    const server = await startTestServer();
    const secret = 'sk_live_51H8s_example\nsecond line\twith tab and unicode \u2713';
    const sealed = await sealSecret({ secret });
    const createdAt = server.clock.value;

    const created = await server.create(sealed, { expiresInSeconds: 3600 });
    expect(created.status).toBe(201);
    expect(created.body).toEqual({
      id: sealed.id,
      expiresAt: new Date(createdAt + 3600 * 1000).toISOString(),
      serverTime: new Date(createdAt).toISOString(),
      requiresRecipient: false,
      requiresPassphrase: false,
    });
    expect(created.headers.get('cache-control')).toBe('no-store');
    expect(ID_PATTERN.test(sealed.id)).toBe(true);

    const meta = await server.request(`/api/secrets/${sealed.id}/meta`);
    expect(meta.status).toBe(200);
    expect(meta.body).toEqual({
      status: 'active',
      expiresAt: new Date(createdAt + 3600 * 1000).toISOString(),
      serverTime: new Date(createdAt).toISOString(),
      requiresRecipient: false,
      requiresPassphrase: false,
    });
    expect(meta.headers.get('cache-control')).toBe('no-store');

    const prepared = await server.prepare(sealed);
    expect(prepared.status).toBe(200);
    expect(prepared.body.header).toEqual(sealed.header);
    expect(prepared.body.verifier).toBe(sealed.verifier);
    expect(prepared.body.expiresAt).toBe(new Date(createdAt + 3600 * 1000).toISOString());
    // The prepare response confirms the key but never serves ciphertext.
    expect(prepared.body.ciphertext).toBeUndefined();
    expect(prepared.body.iv).toBeUndefined();
    expect(prepared.body.verifier).not.toBe(sealed.key);
    expect(prepared.headers.get('cache-control')).toBe('no-store');
    expect(server.store.getRow(sealed.id)).toBeDefined();

    // A wrong link key must not reveal the verifier or burn the secret.
    const wrongKeyVault = await sealSecret({ secret: 'other' });
    const wrongKeyToken = await computeReadToken(wrongKeyVault.key, sealed.id);
    const wrongKey = await server.post(`/api/secrets/${sealed.id}/prepare`, {
      token: wrongKeyToken,
    });
    expect(wrongKey.status).toBe(403);
    expect(wrongKey.body.error.code).toBe('invalid_link');
    expect(wrongKey.body.header).toBeUndefined();
    expect(wrongKey.body.verifier).toBeUndefined();
    expect(server.store.getRow(sealed.id)).toBeDefined();

    const burned = await server.burn(sealed);
    expect(burned.status).toBe(200);
    expect(burned.body.header).toEqual(sealed.header);
    expect(burned.body.iv).toBe(sealed.envelope.iv);
    expect(burned.body.ciphertext).toBe(sealed.envelope.ciphertext);
    expect(burned.headers.get('cache-control')).toBe('no-store');

    const header = parseVaultHeader(burned.body.header);
    const material = await deriveVaultMaterial(header, sealed.key);
    expect(material.verifier).toBe(burned.body.verifier ?? sealed.verifier);
    const plaintext = await decryptVault(
      header,
      material.encryptionKey,
      burned.body.iv,
      burned.body.ciphertext,
    );
    expect(decodeSecretText(plaintext)).toBe(secret);

    // Server-side row is gone; every subsequent access fails closed.
    expect(server.store.getRow(sealed.id)).toBeUndefined();
    expect((await server.request(`/api/secrets/${sealed.id}/meta`)).status).toBe(404);
    const secondPrepare = await server.prepare(sealed);
    expect(secondPrepare.status).toBe(404);
    expect(secondPrepare.body.error.code).toBe('gone');
    const secondBurn = await server.burn(sealed);
    expect(secondBurn.status).toBe(404);
    expect(secondBurn.body.error.code).toBe('gone');
  });

  it('enforces recipient allowlists and never burns on wrong ID, wrong token or wrong passphrase', async () => {
    const server = await startTestServer();
    const secret = 'postgres://admin:correct-horse@db.internal:5432/prod';
    const sealed = await sealSecret({ secret, passphrase: PASSPHRASE, kdf: FAST_KDF });

    const created = await server.create(sealed, {
      recipients: [RECIPIENT_A, ' sam@acme.com ', RECIPIENT_B, 'alex@acme.com', ''],
    });
    expect(created.status).toBe(201);
    expect(created.body.requiresRecipient).toBe(true);
    expect(created.body.requiresPassphrase).toBe(true);
    expect(server.store.countRecipients(sealed.id)).toBe(2);

    const meta = await server.request(`/api/secrets/${sealed.id}/meta`);
    expect(meta.body.requiresRecipient).toBe(true);
    expect(meta.body.requiresPassphrase).toBe(true);

    // Missing recipient ID.
    const missingRecipient = await server.prepare(sealed);
    expect(missingRecipient.status).toBe(400);
    expect(missingRecipient.body.error.code).toBe('recipient_required');

    // Wrong recipient ID does not leak and does not burn.
    const wrongRecipient = await server.prepare(sealed, { recipientId: 'mallory@acme.com' });
    expect(wrongRecipient.status).toBe(403);
    expect(wrongRecipient.body.error.code).toBe('recipient_not_allowed');
    expect(server.store.getRow(sealed.id)).toBeDefined();

    // A bad link token is rejected before the recipient list is checked, so it
    // cannot be used as a membership oracle.
    const other = await sealSecret({ secret: 'other' });
    const forgedToken = await computeReadToken(other.key, sealed.id);
    const badToken = await server.prepare(sealed, { token: forgedToken, recipientId: 'mallory@acme.com' });
    expect(badToken.status).toBe(403);
    expect(badToken.body.error.code).toBe('invalid_link');
    const malformedToken = await server.post(`/api/secrets/${sealed.id}/prepare`, {
      token: 'not-base64url!!',
      recipientId: RECIPIENT_A,
    });
    expect(malformedToken.status).toBe(403);
    expect(malformedToken.body.error.code).toBe('invalid_link');

    // Correct recipient ID (case-insensitive, whitespace-insensitive, Unicode-normalized).
    const prepared = await server.prepare(sealed, { recipientId: '  ALEX@acme.com ' });
    expect(prepared.status).toBe(200);
    expect(prepared.body.header).toEqual(sealed.header);
    expect(prepared.body.verifier).toBe(sealed.verifier);

    // Wrong passphrase is a local verifier mismatch. No burn occurs.
    const wrongMaterial = await deriveVaultMaterial(prepared.body.header, sealed.key, 'wrong passphrase');
    expect(wrongMaterial.verifier).not.toBe(prepared.body.verifier);
    expect(server.store.getRow(sealed.id)).toBeDefined();

    // Burn with wrong recipient / wrong token still refuses and leaves the row.
    expect((await server.burn(sealed, { recipientId: 'mallory@acme.com' })).status).toBe(403);
    expect((await server.burn(sealed, { token: forgedToken, recipientId: RECIPIENT_A })).status).toBe(403);
    expect((await server.post(`/api/secrets/${sealed.id}/burn`, { recipientId: RECIPIENT_A })).status).toBe(403);
    expect(server.store.getRow(sealed.id)).toBeDefined();
    expect(server.store.countRecipients(sealed.id)).toBe(2);

    // Correct passphrase derivation + correct recipient burn succeeds.
    const material = await deriveVaultMaterial(prepared.body.header, sealed.key, PASSPHRASE);
    expect(material.verifier).toBe(prepared.body.verifier);
    const burned = await server.burn(sealed, { recipientId: RECIPIENT_A });
    expect(burned.status).toBe(200);
    const plaintext = await decryptVault(
      burned.body.header,
      material.encryptionKey,
      burned.body.iv,
      burned.body.ciphertext,
    );
    expect(decodeSecretText(plaintext)).toBe(secret);
    expect(server.store.getRow(sealed.id)).toBeUndefined();
    expect(server.store.countRecipients(sealed.id)).toBe(0);
    expect((await server.request(`/api/secrets/${sealed.id}/meta`)).status).toBe(404);
  });

  it('allows only one winner when several recipients burn the same secret concurrently', async () => {
    const server = await startTestServer();
    const sealed = await sealSecret({ secret: 'one winner only' });
    expect((await server.create(sealed)).status).toBe(201);
    const token = await computeReadToken(sealed.key, sealed.id);
    const payload = makeAuthPayload(token);

    const responses = await Promise.all(
      Array.from({ length: 6 }, () => server.post(`/api/secrets/${sealed.id}/burn`, payload)),
    );
    const winners = responses.filter((response) => response.status === 200);
    const gone = responses.filter((response) => response.status === 404);
    expect(winners).toHaveLength(1);
    expect(gone).toHaveLength(5);
    expect(gone.every((response) => response.body.error.code === 'gone')).toBe(true);
    expect(winners[0]?.body.ciphertext).toBe(sealed.envelope.ciphertext);
    expect(server.store.getRow(sealed.id)).toBeUndefined();
  });
});

describe('expiry and cleanup', () => {
  it('rejects access at expiry and removes expired rows through meta, burn and cleanup', async () => {
    const server = await startTestServer();
    const start = server.clock.value;

    // Meta path: active until the exact expiry millisecond, then gone + deleted.
    const metaVault = await sealSecret({ secret: 'meta expiry' });
    expect((await server.create(metaVault, { expiresInSeconds: 60 })).status).toBe(201);
    server.clock.value = start + 59_999;
    expect((await server.request(`/api/secrets/${metaVault.id}/meta`)).status).toBe(200);
    server.clock.value = start + 60_000;
    const expiredMeta = await server.request(`/api/secrets/${metaVault.id}/meta`);
    expect(expiredMeta.status).toBe(404);
    expect(expiredMeta.body.error.code).toBe('gone');
    expect(server.store.getRow(metaVault.id)).toBeUndefined();

    // Burn path: an expired secret is deleted, never returned.
    // (The clock is at start + 60s now, so this vault expires at start + 120s.)
    const burnVault = await sealSecret({ secret: 'burn expiry' });
    expect((await server.create(burnVault, { expiresInSeconds: 60 })).status).toBe(201);
    server.clock.value = start + 120_000;
    const expiredBurn = await server.burn(burnVault);
    expect(expiredBurn.status).toBe(404);
    expect(expiredBurn.body.error.code).toBe('gone');
    expect(server.store.getRow(burnVault.id)).toBeUndefined();

    // Prepare path. (Created at start + 120s, expires at start + 180s.)
    const prepareVault = await sealSecret({ secret: 'prepare expiry' });
    expect((await server.create(prepareVault, { expiresInSeconds: 60 })).status).toBe(201);
    server.clock.value = start + 180_000;
    expect((await server.prepare(prepareVault)).status).toBe(404);
    expect(server.store.getRow(prepareVault.id)).toBeUndefined();

    // Background cleanup equivalent. Created at start + 180s:
    // cleanupA expires at +240s, cleanupB at +300s, cleanupC at +3780s.
    const cleanupA = await sealSecret({ secret: 'cleanup a' });
    const cleanupB = await sealSecret({ secret: 'cleanup b', passphrase: 'pw for cleanup', kdf: FAST_KDF });
    const cleanupC = await sealSecret({ secret: 'cleanup c' });
    expect((await server.create(cleanupA, { expiresInSeconds: 60 })).status).toBe(201);
    expect((await server.create(cleanupB, { expiresInSeconds: 120, recipients: [RECIPIENT_A] })).status).toBe(201);
    expect((await server.create(cleanupC, { expiresInSeconds: 3600 })).status).toBe(201);
    server.clock.value = start + 300_000;
    expect(server.cleanupExpired()).toBe(2);
    expect(server.store.getRow(cleanupA.id)).toBeUndefined();
    expect(server.store.getRow(cleanupB.id)).toBeUndefined();
    expect(server.store.getRow(cleanupC.id)).toBeDefined();
    expect(server.store.countRecipients(cleanupB.id)).toBe(0);
  });
});

describe('request validation and errors', () => {
  it('reports health, method errors and unknown routes as JSON', async () => {
    const server = await startTestServer();
    const health = await server.request('/api/health');
    expect(health.status).toBe(200);
    expect(health.body).toEqual({ ok: true });

    const wrongMethod = await server.request('/api/secrets');
    expect(wrongMethod.status).toBe(405);
    expect(wrongMethod.headers.get('allow')).toBe('POST');

    const metaPost = await server.post('/api/secrets/aaaaaaaaaaaaaaaaaaaaaa/meta', {});
    expect(metaPost.status).toBe(405);
    expect(metaPost.headers.get('allow')).toBe('GET');

    const unknown = await server.request('/api/nope');
    expect(unknown.status).toBe(404);
    expect(unknown.body.error.code).toBe('not_found');
  });

  it('rejects malformed bodies and invalid create fields with precise errors', async () => {
    const server = await startTestServer();
    const sealed = await sealSecret({ secret: 'validation secret' });
    const base = makeCreatePayload(sealed);

    const invalidJson = await server.request('/api/secrets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{"id":',
    });
    expect(invalidJson.status).toBe(400);
    expect(invalidJson.body.error.code).toBe('invalid_json');

    const wrongType = await server.request('/api/secrets', {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: '{}',
    });
    expect(wrongType.status).toBe(415);
    expect(wrongType.body.error.code).toBe('unsupported_media_type');

    const arrayBody = await server.post('/api/secrets', []);
    expect(arrayBody.status).toBe(400);
    expect(arrayBody.body.error.code).toBe('invalid_request');

    const tooLarge = await server.request('/api/secrets', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ padding: 'x'.repeat(MAX_JSON_BODY_BYTES + 100) }),
    });
    expect(tooLarge.status).toBe(413);
    expect(tooLarge.body.error.code).toBe('payload_too_large');

    const cases: Array<[Record<string, unknown>, string]> = [
      [{ ...base, id: 'too-short' }, 'invalid_id'],
      [{ ...base, id: '../../etc/passwd' }, 'invalid_id'],
      [{ ...base, envelope: { ...sealed.envelope, v: 2 } }, 'invalid_envelope'],
      [{ ...base, envelope: { ...sealed.envelope, mode: 'passphrase', kdf: null } }, 'invalid_envelope'],
      [{ ...base, envelope: { ...sealed.envelope, salt: `${sealed.envelope.salt}=` } }, 'invalid_envelope'],
      [{ ...base, envelope: { ...sealed.envelope, iv: bytesToB64u(new Uint8Array(8)) } }, 'invalid_envelope'],
      [{ ...base, envelope: { ...sealed.envelope, ciphertext: bytesToB64u(new Uint8Array(8)) } }, 'invalid_envelope'],
      [{ ...base, envelope: { ...sealed.envelope, kdf: { name: 'argon2id', memoryKiB: 19456, iterations: 2, parallelism: 1 } } }, 'invalid_envelope'],
      [{ ...base, envelope: { ...sealed.envelope, ciphertext: `${sealed.envelope.ciphertext}=` } }, 'invalid_envelope'],
      [{ ...base, verifier: bytesToB64u(new Uint8Array(31)) }, 'invalid_request'],
      [{ ...base, tokenHash: 'not-valid-@@' }, 'invalid_request'],
      [{ ...base, expiresInSeconds: 59 }, 'invalid_expiry'],
      [{ ...base, expiresInSeconds: MAX_EXPIRY_SECONDS + 1 }, 'invalid_expiry'],
      [{ ...base, expiresInSeconds: 60.5 }, 'invalid_expiry'],
      [{ ...base, expiresInSeconds: '3600' }, 'invalid_expiry'],
      [{ ...base, recipients: 'alex@acme.com' }, 'invalid_recipients'],
      [{ ...base, recipients: [123] }, 'invalid_recipients'],
      [{ ...base, recipients: Array.from({ length: MAX_RECIPIENT_IDS + 1 }, (_, i) => `user${i}@acme.com`) }, 'invalid_recipients'],
      [{ ...base, recipients: ['x'.repeat(255)] }, 'invalid_recipients'],
      [{ ...base, recipients: ['bad\ncontrol'] }, 'invalid_recipients'],
    ];

    for (const [payload, expectedCode] of cases) {
      const response = await server.post('/api/secrets', payload);
      expect(response.status, JSON.stringify(response.body)).toBe(400);
      expect(response.body.error.code, JSON.stringify(response.body)).toBe(expectedCode);
    }
    expect(server.store.getRow(sealed.id)).toBeUndefined();

    // Valid create, then duplicate ID is a conflict.
    expect((await server.post('/api/secrets', base)).status).toBe(201);
    const duplicate = await server.post('/api/secrets', base);
    expect(duplicate.status).toBe(409);
    expect(duplicate.body.error.code).toBe('id_conflict');
  });

  it('validates prepare/burn bodies and handles malformed IDs as gone', async () => {
    const server = await startTestServer();
    const sealed = await sealSecret({ secret: 'edge cases' });
    expect((await server.create(sealed)).status).toBe(201);

    const noJson = await server.post(`/api/secrets/${sealed.id}/prepare`, undefined);
    expect(noJson.status).toBe(400);
    expect(noJson.body.error.code).toBe('invalid_json');

    const arrayPrepare = await server.post(`/api/secrets/${sealed.id}/prepare`, []);
    expect(arrayPrepare.status).toBe(400);
    expect(arrayPrepare.body.error.code).toBe('invalid_request');

    const arrayBurn = await server.post(`/api/secrets/${sealed.id}/burn`, []);
    expect(arrayBurn.status).toBe(400);
    expect(arrayBurn.body.error.code).toBe('invalid_request');

    // Malformed IDs are indistinguishable from gone secrets.
    const badMeta = await server.request('/api/secrets/not-a-real-id/meta');
    expect(badMeta.status).toBe(404);
    expect(badMeta.body.error.code).toBe('gone');
    const badPrepare = await server.post('/api/secrets/not-a-real-id/prepare', { token: 'x' });
    expect(badPrepare.status).toBe(404);
    expect(badPrepare.body.error.code).toBe('gone');
    const badBurn = await server.post('/api/secrets/not-a-real-id/burn', { token: 'x' });
    expect(badBurn.status).toBe(404);
    expect(badBurn.body.error.code).toBe('gone');

    // The real secret was untouched by all of the above.
    expect(server.store.getRow(sealed.id)).toBeDefined();
  });
});

describe('rate limiting and security headers', () => {
  it('rate limits creates per client, returns Retry-After, and refills over time', async () => {
    const server = await startTestServer({
      rateLimit: true,
      rateLimitRules: { create: { capacity: 2, windowMs: 60_000 } },
    });
    const payloads = await Promise.all([
      sealSecret({ secret: 'rate 1' }),
      sealSecret({ secret: 'rate 2' }),
      sealSecret({ secret: 'rate 3' }),
    ]);

    const first = await server.create(payloads[0] as SealedVault);
    const second = await server.create(payloads[1] as SealedVault);
    const third = await server.create(payloads[2] as SealedVault);
    expect(first.status).toBe(201);
    expect(second.status).toBe(201);
    expect(third.status).toBe(429);
    expect(third.body.error.code).toBe('rate_limited');
    expect(Number(third.headers.get('retry-after'))).toBeGreaterThanOrEqual(1);
    expect(server.store.getRow((payloads[2] as SealedVault).id)).toBeUndefined();

    // capacity 2 per 60s means one token refills after 30s.
    server.clock.value += 30_000;
    const refilled = await server.create(payloads[2] as SealedVault);
    expect(refilled.status).toBe(201);
  });

  it('sets strict security headers and omits HSTS unless enabled', async () => {
    const plain = await startTestServer();
    const plainHealth = await plain.request('/api/health');
    expect(plainHealth.headers.get('strict-transport-security')).toBeNull();

    const server = await startTestServer({ hsts: true });
    const health = await server.request('/api/health');
    const csp = health.headers.get('content-security-policy') ?? '';
    const scriptSrc = csp.split(';').map((part) => part.trim()).find((part) => part.startsWith('script-src '));
    expect(scriptSrc).toBe("script-src 'self' 'wasm-unsafe-eval'");
    expect(csp).toContain("default-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("base-uri 'none'");
    expect(health.headers.get('x-content-type-options')).toBe('nosniff');
    expect(health.headers.get('x-frame-options')).toBe('DENY');
    expect(health.headers.get('referrer-policy')).toBe('no-referrer');
    expect(health.headers.get('cross-origin-opener-policy')).toBe('same-origin');
    expect(health.headers.get('cross-origin-resource-policy')).toBe('same-origin');
    expect(health.headers.get('permissions-policy')).toContain('camera=()');
    expect(health.headers.get('strict-transport-security')).toBe('max-age=31536000; includeSubDomains');
    expect(health.headers.get('cache-control')).toBe('no-store');

    // Error responses keep the same headers.
    const error = await server.request('/api/nope');
    expect(error.status).toBe(404);
    expect(error.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
    expect(error.headers.get('x-content-type-options')).toBe('nosniff');
  });
});

describe('data at rest', () => {
  it('stores only ciphertext and hashes, and overwrites deleted ciphertext on burn', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'bar-store-test-'));
    const dbPath = join(dir, 'bar.sqlite');
    let store = openStore(dbPath);
    const server = await startTestServer({ store });
    try {
      const secret = 'UNIQUE-PLAINTEXT-MARKER-7f3a9c1b';
      const passphrase = 'UNIQUE-PASSPHRASE-MARKER-4d2e8a6f';
      const recipient = 'unique-recipient-marker@example.test';
      const sealed = await sealSecret({ secret, passphrase, kdf: FAST_KDF });
      const created = await server.create(sealed, { recipients: [recipient] });
      expect(created.status).toBe(201);

      // While active, the raw database file must contain the ciphertext bytes
      // but none of the readable sensitive values or keys/tokens.
      const beforeBurn = readFileSync(dbPath);
      const ciphertextBytes = parseB64u(sealed.envelope.ciphertext);
      const token = await computeReadToken(sealed.key, sealed.id);
      expect(beforeBurn.includes(Buffer.from(ciphertextBytes))).toBe(true);
      for (const marker of [
        secret,
        secret.toLowerCase(),
        passphrase,
        recipient,
        normalizeForSearch(recipient),
        sealed.key,
        token,
        sealed.verifier,
        sealed.tokenHash,
      ]) {
        expect(beforeBurn.includes(Buffer.from(marker, 'utf8')), `database leaked ${marker}`).toBe(false);
      }
      // Raw secret bytes (not just the base64url text) are absent too.
      expect(beforeBurn.includes(Buffer.from(secret, 'utf8'))).toBe(false);
      expect(beforeBurn.includes(Buffer.from(passphrase, 'utf8'))).toBe(false);
      expect(beforeBurn.includes(Buffer.from(recipient, 'utf8'))).toBe(false);
      expect(beforeBurn.includes(Buffer.from(recipient.toLowerCase(), 'utf8'))).toBe(false);

      // Burn the secret, then verify ciphertext is gone from the closed file.
      const burned = await server.burn(sealed, { recipientId: recipient });
      expect(burned.status).toBe(200);
      expect(burned.body.ciphertext).toBe(sealed.envelope.ciphertext);

      // Close via the test server helper so SQLite flushes everything.
      await server.close();
      openServers.pop();

      const afterBurn = readFileSync(dbPath);
      expect(afterBurn.includes(Buffer.from(ciphertextBytes))).toBe(false);
      expect(afterBurn.includes(Buffer.from(sealed.verifier, 'utf8'))).toBe(false);
      expect(afterBurn.includes(Buffer.from(secret, 'utf8'))).toBe(false);

      // Reopening proves the row and its recipient hashes are gone.
      store = openStore(dbPath);
      expect(store.getRow(sealed.id)).toBeUndefined();
      expect(store.countRecipients(sealed.id)).toBe(0);
      store.close();
    } finally {
      // If an assertion failed before the explicit close, clean up safely.
      try {
        store.close();
      } catch {
        // already closed
      }
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

function normalizeForSearch(value: string): string {
  return value.normalize('NFKC').trim().toLowerCase();
}
