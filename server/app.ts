import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import {
  FORMAT_VERSION,
  ID_PATTERN,
  MAX_EXPIRY_SECONDS,
  MAX_RECIPIENT_ID_LENGTH,
  MIN_EXPIRY_SECONDS,
  READ_TOKEN_BYTES,
  SALT_BYTES,
  VERIFIER_BYTES,
  IV_BYTES,
} from '../shared/constants.ts';
import {
  bytesToB64u,
  parseB64u,
  parseWireEnvelope,
  VaultError,
  type KdfParams,
  type VaultHeader,
} from '../shared/crypto.ts';
import {
  normalizeRecipientId,
  parseRecipientList,
  ValidationError,
} from '../shared/validation.ts';
import {
  applySecurityHeaders,
  getClientKey,
  HttpError,
  readJsonBody,
  sendError,
  sendJson,
} from './http.ts';
import { RateLimiter, type RateLimitGroup, type RateLimitRule } from './rate-limit.ts';
import { serveStatic } from './static.ts';
import type { NewSecretRow, SecretRow, SecretStore } from './store.ts';

export const DEFAULT_RATE_LIMITS: Record<RateLimitGroup, RateLimitRule> = {
  create: { capacity: 20, windowMs: 10 * 60_000 },
  meta: { capacity: 120, windowMs: 60_000 },
  prepare: { capacity: 60, windowMs: 5 * 60_000 },
  burn: { capacity: 60, windowMs: 5 * 60_000 },
};

export interface BarAppOptions {
  store: SecretStore;
  /** Server-side key for HMAC of recipient IDs. At least 16 bytes. */
  pepper: Uint8Array;
  /** Built frontend directory. Omit for an API-only server. */
  webDir?: string;
  /** Injectable clock (milliseconds since epoch) for tests. */
  now?: () => number;
  trustProxy?: boolean;
  hsts?: boolean;
  rateLimit?: boolean;
  rateLimitRules?: Partial<Record<RateLimitGroup, RateLimitRule>>;
  /** 0 disables the background cleanup timer. Defaults to 60 seconds. */
  cleanupIntervalMs?: number;
  logger?: Pick<Console, 'error'>;
}

export interface BarApp {
  handler: (req: IncomingMessage, res: ServerResponse) => void;
  cleanupExpired: () => number;
  close: () => void;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function goneError(): HttpError {
  return new HttpError(404, 'gone', 'This secret is gone or has expired.');
}

function recipientError(kind: 'recipient_required' | 'recipient_not_allowed'): HttpError {
  if (kind === 'recipient_required') {
    return new HttpError(400, 'recipient_required', 'Enter your user ID to open this secret.', {
      field: 'recipientId',
    });
  }
  return new HttpError(
    403,
    'recipient_not_allowed',
    "That user ID isn't on this secret's recipient list.",
    { field: 'recipientId' },
  );
}

function rowToHeader(row: SecretRow): VaultHeader {
  if (row.version !== FORMAT_VERSION) {
    throw new Error('Unsupported vault version in database.');
  }
  let kdf: KdfParams | null = null;
  if (row.mode === 'passphrase') {
    if (
      row.kdf_memory_kib === null ||
      row.kdf_iterations === null ||
      row.kdf_parallelism === null
    ) {
      throw new Error('Passphrase vault is missing KDF parameters.');
    }
    kdf = {
      name: 'argon2id',
      memoryKiB: row.kdf_memory_kib,
      iterations: row.kdf_iterations,
      parallelism: row.kdf_parallelism,
    };
  }
  return {
    v: FORMAT_VERSION,
    id: row.id,
    mode: row.mode,
    salt: bytesToB64u(row.salt),
    kdf,
  };
}

function hashRecipientId(pepper: Uint8Array, normalizedId: string): Buffer {
  return createHmac('sha256', pepper)
    .update('bar/v1/recipient|', 'utf8')
    .update(normalizedId, 'utf8')
    .digest();
}

function tokenMatches(row: SecretRow, tokenValue: unknown): boolean {
  if (typeof tokenValue !== 'string') {
    return false;
  }
  let tokenBytes: Uint8Array;
  try {
    tokenBytes = parseB64u(tokenValue, READ_TOKEN_BYTES);
  } catch {
    return false;
  }
  const submittedHash = createHash('sha256').update(tokenBytes).digest();
  const storedHash = Buffer.from(row.token_hash);
  if (storedHash.byteLength !== submittedHash.byteLength) {
    return false;
  }
  return timingSafeEqual(submittedHash, storedHash);
}

type RecipientOutcome =
  | { kind: 'ok' }
  | { kind: 'recipient_required' }
  | { kind: 'recipient_not_allowed' };

export function createBarApp(options: BarAppOptions): BarApp {
  const { store } = options;
  const pepper = Buffer.from(options.pepper);
  if (pepper.byteLength < 16) {
    throw new Error('Scope pepper must be at least 16 bytes.');
  }

  const now = options.now ?? (() => Date.now());
  const trustProxy = Boolean(options.trustProxy);
  const hsts = Boolean(options.hsts);
  const logger = options.logger ?? console;
  const webDir = options.webDir;
  const limiter =
    options.rateLimit === false
      ? null
      : new RateLimiter({ ...DEFAULT_RATE_LIMITS, ...(options.rateLimitRules ?? {}) });

  function enforceLimit(group: RateLimitGroup, req: IncomingMessage, nowMs: number): void {
    if (!limiter) {
      return;
    }
    const result = limiter.consume(group, getClientKey(req, trustProxy), nowMs);
    if (!result.allowed) {
      throw new HttpError(429, 'rate_limited', 'Too many requests. Wait a moment and try again.', {
        headers: { 'Retry-After': String(result.retryAfterSeconds) },
      });
    }
  }

  function getActiveRow(id: string, nowMs: number): SecretRow | undefined {
    if (!ID_PATTERN.test(id)) {
      return undefined;
    }
    const row = store.getRow(id);
    if (!row) {
      return undefined;
    }
    if (row.expires_at <= nowMs) {
      store.deleteRow(id);
      return undefined;
    }
    return row;
  }

  function checkRecipient(row: SecretRow, recipientValue: unknown): RecipientOutcome {
    if (!row.requires_recipient) {
      return { kind: 'ok' };
    }
    if (typeof recipientValue !== 'string') {
      return { kind: 'recipient_required' };
    }
    if (recipientValue.length > 2048) {
      return { kind: 'recipient_not_allowed' };
    }
    const normalized = normalizeRecipientId(recipientValue);
    if (normalized.length === 0) {
      return { kind: 'recipient_required' };
    }
    if (
      normalized.length > MAX_RECIPIENT_ID_LENGTH ||
      /[\u0000-\u001f\u007f]/.test(normalized)
    ) {
      return { kind: 'recipient_not_allowed' };
    }
    const hash = hashRecipientId(pepper, normalized);
    return store.hasRecipient(row.id, hash)
      ? { kind: 'ok' }
      : { kind: 'recipient_not_allowed' };
  }

  async function handleCreate(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const nowMs = now();
    enforceLimit('create', req, nowMs);

    const body = await readJsonBody(req);
    if (!isRecord(body)) {
      throw new HttpError(400, 'invalid_request', 'Request body must be a JSON object.');
    }

    if (typeof body.id !== 'string' || !ID_PATTERN.test(body.id)) {
      throw new HttpError(400, 'invalid_id', 'The secret ID is invalid.', { field: 'id' });
    }
    const id = body.id;

    let envelope;
    try {
      envelope = parseWireEnvelope(body.envelope);
    } catch (error) {
      if (error instanceof VaultError) {
        throw new HttpError(400, 'invalid_envelope', error.message, { field: 'envelope' });
      }
      throw error;
    }

    let verifierBytes: Uint8Array;
    let tokenHashBytes: Uint8Array;
    try {
      verifierBytes = parseB64u(body.verifier, VERIFIER_BYTES);
      tokenHashBytes = parseB64u(body.tokenHash, READ_TOKEN_BYTES);
    } catch {
      throw new HttpError(400, 'invalid_request', 'The verifier or token hash is invalid.', {
        field: 'verifier',
      });
    }

    const expiresInSeconds = body.expiresInSeconds;
    if (
      typeof expiresInSeconds !== 'number' ||
      !Number.isInteger(expiresInSeconds) ||
      expiresInSeconds < MIN_EXPIRY_SECONDS ||
      expiresInSeconds > MAX_EXPIRY_SECONDS
    ) {
      throw new HttpError(
        400,
        'invalid_expiry',
        'Expiry must be between 1 minute and 30 days.',
        { field: 'expiresInSeconds' },
      );
    }

    const recipientsValue = body.recipients === undefined ? [] : body.recipients;
    if (!Array.isArray(recipientsValue)) {
      throw new HttpError(400, 'invalid_recipients', 'Recipients must be a list of user IDs.', {
        field: 'recipients',
      });
    }

    let recipientIds: string[];
    try {
      recipientIds = parseRecipientList(recipientsValue);
    } catch (error) {
      if (error instanceof ValidationError) {
        throw new HttpError(400, 'invalid_recipients', error.message, { field: 'recipients' });
      }
      throw error;
    }

    const recipientHashes = recipientIds.map((recipientId) => hashRecipientId(pepper, recipientId));
    const kdf = envelope.kdf;
    const expiresAt = nowMs + expiresInSeconds * 1000;

    let saltBytes: Uint8Array;
    let ivBytes: Uint8Array;
    let ciphertextBytes: Uint8Array;
    try {
      saltBytes = parseB64u(envelope.salt, SALT_BYTES);
      ivBytes = parseB64u(envelope.iv, IV_BYTES);
      ciphertextBytes = parseB64u(envelope.ciphertext);
    } catch (error) {
      if (error instanceof VaultError) {
        throw new HttpError(400, 'invalid_envelope', error.message, { field: 'envelope' });
      }
      throw error;
    }

    const row: NewSecretRow = {
      id,
      version: envelope.v,
      mode: envelope.mode,
      salt: saltBytes,
      kdf_memory_kib: kdf?.memoryKiB ?? null,
      kdf_iterations: kdf?.iterations ?? null,
      kdf_parallelism: kdf?.parallelism ?? null,
      iv: ivBytes,
      ciphertext: ciphertextBytes,
      verifier: verifierBytes,
      token_hash: tokenHashBytes,
      requires_recipient: recipientHashes.length > 0 ? 1 : 0,
      created_at: nowMs,
      expires_at: expiresAt,
    };

    if (store.getRow(id)) {
      throw new HttpError(409, 'id_conflict', 'That link ID is already in use. Please try again.');
    }

    try {
      store.insertSecret(row, recipientHashes);
    } catch (error) {
      if (error instanceof Error && /UNIQUE constraint failed/i.test(error.message)) {
        throw new HttpError(409, 'id_conflict', 'That link ID is already in use. Please try again.');
      }
      throw error;
    }

    sendJson(res, 201, {
      id,
      expiresAt: iso(expiresAt),
      serverTime: iso(nowMs),
      requiresRecipient: recipientHashes.length > 0,
      requiresPassphrase: envelope.mode === 'passphrase',
    });
  }

  async function handleMeta(
    req: IncomingMessage,
    res: ServerResponse,
    id: string,
  ): Promise<void> {
    const nowMs = now();
    enforceLimit('meta', req, nowMs);

    const row = getActiveRow(id, nowMs);
    if (!row) {
      throw goneError();
    }

    sendJson(res, 200, {
      status: 'active',
      expiresAt: iso(row.expires_at),
      serverTime: iso(nowMs),
      requiresRecipient: row.requires_recipient === 1,
      requiresPassphrase: row.mode === 'passphrase',
    });
  }

  async function handlePrepare(
    req: IncomingMessage,
    res: ServerResponse,
    id: string,
  ): Promise<void> {
    const nowMs = now();
    enforceLimit('prepare', req, nowMs);

    const body = await readJsonBody(req);
    if (!isRecord(body)) {
      throw new HttpError(400, 'invalid_request', 'Request body must be a JSON object.');
    }
    if (!ID_PATTERN.test(id)) {
      throw goneError();
    }

    const row = getActiveRow(id, nowMs);
    if (!row) {
      throw goneError();
    }
    if (!tokenMatches(row, body.token)) {
      throw new HttpError(403, 'invalid_link', "This link isn't valid for this secret.", {
        field: 'token',
      });
    }

    const recipient = checkRecipient(row, body.recipientId);
    if (recipient.kind !== 'ok') {
      throw recipientError(recipient.kind);
    }

    sendJson(res, 200, {
      header: rowToHeader(row),
      verifier: bytesToB64u(row.verifier),
      expiresAt: iso(row.expires_at),
      serverTime: iso(nowMs),
    });
  }

  type BurnOutcome =
    | { kind: 'ok'; row: SecretRow }
    | { kind: 'gone' }
    | { kind: 'invalid_link' }
    | { kind: 'recipient_required' }
    | { kind: 'recipient_not_allowed' };

  async function handleBurn(
    req: IncomingMessage,
    res: ServerResponse,
    id: string,
  ): Promise<void> {
    const nowMs = now();
    enforceLimit('burn', req, nowMs);

    const body = await readJsonBody(req);
    if (!isRecord(body)) {
      throw new HttpError(400, 'invalid_request', 'Request body must be a JSON object.');
    }
    if (!ID_PATTERN.test(id)) {
      throw goneError();
    }

    const outcome = store.transaction<BurnOutcome>(() => {
      const row = store.getRow(id);
      if (!row) {
        return { kind: 'gone' };
      }
      if (row.expires_at <= nowMs) {
        store.deleteRow(id);
        return { kind: 'gone' };
      }
      if (!tokenMatches(row, body.token)) {
        return { kind: 'invalid_link' };
      }
      const recipient = checkRecipient(row, body.recipientId);
      if (recipient.kind !== 'ok') {
        return { kind: recipient.kind };
      }
      if (!store.deleteRow(id)) {
        return { kind: 'gone' };
      }
      return { kind: 'ok', row };
    });

    if (outcome.kind === 'gone') {
      throw goneError();
    }
    if (outcome.kind === 'invalid_link') {
      throw new HttpError(403, 'invalid_link', "This link isn't valid for this secret.", {
        field: 'token',
      });
    }
    if (outcome.kind !== 'ok') {
      throw recipientError(outcome.kind);
    }

    sendJson(res, 200, {
      header: rowToHeader(outcome.row),
      iv: bytesToB64u(outcome.row.iv),
      ciphertext: bytesToB64u(outcome.row.ciphertext),
      expiresAt: iso(outcome.row.expires_at),
      serverTime: iso(nowMs),
    });
  }

  async function routeApi(
    req: IncomingMessage,
    res: ServerResponse,
    parts: string[],
  ): Promise<void> {
    const method = req.method ?? 'GET';

    if (parts.length === 2 && parts[1] === 'health') {
      if (method !== 'GET') {
        throw new HttpError(405, 'method_not_allowed', 'Method not allowed.', {
          headers: { Allow: 'GET' },
        });
      }
      sendJson(res, 200, { ok: true });
      return;
    }

    if (parts.length === 2 && parts[1] === 'secrets') {
      if (method !== 'POST') {
        throw new HttpError(405, 'method_not_allowed', 'Method not allowed.', {
          headers: { Allow: 'POST' },
        });
      }
      await handleCreate(req, res);
      return;
    }

    if (parts.length === 4 && parts[1] === 'secrets') {
      const id = parts[2] ?? '';
      const action = parts[3];

      if (action === 'meta') {
        if (method !== 'GET') {
          throw new HttpError(405, 'method_not_allowed', 'Method not allowed.', {
            headers: { Allow: 'GET' },
          });
        }
        await handleMeta(req, res, id);
        return;
      }

      if (action === 'prepare') {
        if (method !== 'POST') {
          throw new HttpError(405, 'method_not_allowed', 'Method not allowed.', {
            headers: { Allow: 'POST' },
          });
        }
        await handlePrepare(req, res, id);
        return;
      }

      if (action === 'burn') {
        if (method !== 'POST') {
          throw new HttpError(405, 'method_not_allowed', 'Method not allowed.', {
            headers: { Allow: 'POST' },
          });
        }
        await handleBurn(req, res, id);
        return;
      }
    }

    throw new HttpError(404, 'not_found', 'Not found.');
  }

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    applySecurityHeaders(res, { hsts });

    try {
      const url = new URL(req.url ?? '/', 'http://bar.local');
      const pathname = url.pathname;

      if (pathname === '/api' || pathname.startsWith('/api/')) {
        const parts = pathname.split('/').filter((part) => part.length > 0);
        await routeApi(req, res, parts);
        return;
      }

      await serveStatic(req, res, pathname, webDir);
    } catch (error) {
      if (error instanceof HttpError) {
        if (!res.headersSent) {
          sendError(res, error.status, error.code, error.message, error.field, error.headers);
        } else {
          res.end();
        }
        return;
      }
      if (error instanceof VaultError) {
        if (!res.headersSent) {
          sendError(res, 400, 'invalid_request', error.message);
        } else {
          res.end();
        }
        return;
      }
      logger.error(
        `Request failed: ${error instanceof Error ? `${error.name}: ${error.message}` : 'unknown error'}`,
      );
      if (!res.headersSent) {
        sendError(res, 500, 'server_error', 'Something went wrong on the server.');
      } else {
        res.end();
      }
    }
  }

  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    handleRequest(req, res).catch((error: unknown) => {
      logger.error(
        `Request failed: ${error instanceof Error ? `${error.name}: ${error.message}` : 'unknown error'}`,
      );
      if (!res.headersSent) {
        try {
          applySecurityHeaders(res, { hsts });
          sendError(res, 500, 'server_error', 'Something went wrong on the server.');
        } catch {
          res.statusCode = 500;
          res.end();
        }
      } else {
        res.end();
      }
    });
  };

  function cleanupExpired(): number {
    return store.deleteExpired(now());
  }

  let cleanupTimer: NodeJS.Timeout | null = null;
  const cleanupIntervalMs = options.cleanupIntervalMs ?? 60_000;
  if (cleanupIntervalMs > 0) {
    cleanupTimer = setInterval(() => {
      try {
        store.deleteExpired(now());
      } catch (error) {
        logger.error(
          `Cleanup failed: ${error instanceof Error ? error.message : 'unknown error'}`,
        );
      }
    }, cleanupIntervalMs);
    cleanupTimer.unref();
  }

  function close(): void {
    if (cleanupTimer) {
      clearInterval(cleanupTimer);
      cleanupTimer = null;
    }
  }

  return { handler, cleanupExpired, close };
}
