import type { IncomingMessage, ServerResponse } from 'node:http';
import { MAX_JSON_BODY_BYTES } from '../shared/constants.ts';

export interface HttpErrorOptions {
  field?: string;
  headers?: Record<string, string>;
}

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly field?: string;
  readonly headers: Record<string, string>;

  constructor(status: number, code: string, message: string, options: HttpErrorOptions = {}) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.code = code;
    this.field = options.field;
    this.headers = options.headers ?? {};
  }
}

export interface SecurityHeaderOptions {
  hsts: boolean;
}

const CONTENT_SECURITY_POLICY = [
  "default-src 'self'",
  // hash-wasm compiles a bundled WebAssembly module for Argon2id.
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "manifest-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "worker-src 'none'",
].join('; ');

export function applySecurityHeaders(res: ServerResponse, options: SecurityHeaderOptions): void {
  res.setHeader('Content-Security-Policy', CONTENT_SECURITY_POLICY);
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  res.setHeader(
    'Permissions-Policy',
    'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()',
  );
  if (options.hsts) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

export function sendJson(
  res: ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const body = JSON.stringify(payload);
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Length', String(Buffer.byteLength(body)));
  for (const [name, value] of Object.entries(extraHeaders)) {
    res.setHeader(name, value);
  }
  res.end(body);
}

export function sendError(
  res: ServerResponse,
  status: number,
  code: string,
  message: string,
  field?: string,
  extraHeaders: Record<string, string> = {},
): void {
  const error: { code: string; message: string; field?: string } = { code, message };
  if (field) {
    error.field = field;
  }
  sendJson(res, status, { error }, extraHeaders);
}

/**
 * Read and parse a JSON request body with a hard byte limit. The body is never
 * logged. Chunks beyond the limit are discarded and the request is rejected.
 */
export function readJsonBody(
  req: IncomingMessage,
  maxBytes: number = MAX_JSON_BODY_BYTES,
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const contentType = req.headers['content-type'];
    if (contentType && !contentType.toLowerCase().startsWith('application/json')) {
      req.resume();
      reject(new HttpError(415, 'unsupported_media_type', 'Send requests as application/json.'));
      return;
    }

    const declaredLength = req.headers['content-length'];
    if (declaredLength !== undefined) {
      const length = Number(declaredLength);
      if (Number.isFinite(length) && length > maxBytes) {
        req.resume();
        reject(new HttpError(413, 'payload_too_large', 'Request body is too large.'));
        return;
      }
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    const fail = (error: unknown): void => {
      if (settled) {
        return;
      }
      settled = true;
      reject(error);
    };

    req.on('data', (chunk: Buffer | string) => {
      if (settled) {
        return;
      }
      const buffer = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
      total += buffer.byteLength;
      if (total > maxBytes) {
        fail(new HttpError(413, 'payload_too_large', 'Request body is too large.'));
        return;
      }
      chunks.push(buffer);
    });

    req.on('end', () => {
      if (settled) {
        return;
      }
      settled = true;
      if (total === 0) {
        reject(new HttpError(400, 'invalid_json', 'Request body is empty.'));
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks, total).toString('utf8')));
      } catch {
        reject(new HttpError(400, 'invalid_json', 'Request body must be valid JSON.'));
      }
    });

    req.on('aborted', () => {
      fail(new HttpError(400, 'request_aborted', 'The request was aborted.'));
    });

    req.on('error', (error) => {
      fail(error);
    });
  });
}

/**
 * Best-effort client identifier for rate limiting. X-Forwarded-For is trusted
 * only when BAR_TRUST_PROXY is explicitly enabled behind a known proxy.
 */
export function getClientKey(req: IncomingMessage, trustProxy: boolean): string {
  const remote = req.socket.remoteAddress ?? 'unknown';
  if (trustProxy) {
    const header = req.headers['x-forwarded-for'];
    const raw = Array.isArray(header) ? header[0] : header;
    if (typeof raw === 'string') {
      const first = raw.split(',')[0]?.trim();
      if (first) {
        return `xff:${first}`;
      }
    }
  }
  return `remote:${remote}`;
}
