import type { VaultHeader, WireEnvelope } from '../../shared/crypto.ts';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly field?: string;

  constructor(status: number, code: string, message: string, field?: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.field = field;
  }
}

export interface SecretMeta {
  status: 'active';
  expiresAt: string;
  serverTime: string;
  requiresRecipient: boolean;
  requiresPassphrase: boolean;
}

export interface CreateSecretRequest {
  id: string;
  envelope: WireEnvelope;
  verifier: string;
  tokenHash: string;
  expiresInSeconds: number;
  recipients: string[];
}

export interface CreateSecretResponse {
  id: string;
  expiresAt: string;
  serverTime: string;
  requiresRecipient: boolean;
  requiresPassphrase: boolean;
}

export interface AuthRequest {
  token: string;
  recipientId?: string;
}

export interface PreparedSecretResponse {
  header: VaultHeader;
  verifier: string;
  expiresAt: string;
  serverTime: string;
}

export interface BurnedSecretResponse {
  header: VaultHeader;
  iv: string;
  ciphertext: string;
  expiresAt: string;
  serverTime: string;
}

const STATUS_FALLBACK: Record<number, { code: string; message: string }> = {
  400: { code: 'bad_request', message: 'The request was not valid.' },
  403: { code: 'forbidden', message: "That action isn't allowed." },
  404: { code: 'gone', message: 'This secret is gone or has expired.' },
  409: { code: 'conflict', message: 'That conflicted with something else. Please try again.' },
  413: { code: 'payload_too_large', message: 'The request is too large.' },
  415: { code: 'unsupported_media_type', message: 'The request format is not supported.' },
  429: { code: 'rate_limited', message: 'Too many requests. Wait a moment and try again.' },
  500: { code: 'server_error', message: 'Something went wrong on the server. Try again.' },
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

async function toApiError(response: Response): Promise<ApiError> {
  const fallback = STATUS_FALLBACK[response.status] ?? {
    code: 'request_failed',
    message: 'The request failed. Try again.',
  };
  let payload: unknown;
  try {
    payload = await response.json();
  } catch {
    return new ApiError(response.status, fallback.code, fallback.message);
  }
  if (isRecord(payload) && isRecord(payload.error)) {
    const code = typeof payload.error.code === 'string' ? payload.error.code : fallback.code;
    const message = typeof payload.error.message === 'string' ? payload.error.message : fallback.message;
    const field = typeof payload.error.field === 'string' ? payload.error.field : undefined;
    return new ApiError(response.status, code, message, field);
  }
  return new ApiError(response.status, fallback.code, fallback.message);
}

async function apiRequest<T>(path: string, body?: unknown): Promise<T> {
  const init: RequestInit = {
    method: body === undefined ? 'GET' : 'POST',
    cache: 'no-store',
    credentials: 'omit',
    headers: {
      Accept: 'application/json',
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
  };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
  }

  let response: Response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError(0, 'network', "Couldn't reach BAR. Check your connection and try again.");
  }

  if (!response.ok) {
    throw await toApiError(response);
  }

  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError(response.status, 'invalid_response', 'BAR returned an unexpected response.');
  }
}

export function createSecret(payload: CreateSecretRequest): Promise<CreateSecretResponse> {
  return apiRequest<CreateSecretResponse>('/api/secrets', payload);
}

export function getSecretMeta(id: string): Promise<SecretMeta> {
  return apiRequest<SecretMeta>(`/api/secrets/${encodeURIComponent(id)}/meta`);
}

export function prepareSecret(id: string, payload: AuthRequest): Promise<PreparedSecretResponse> {
  return apiRequest<PreparedSecretResponse>(
    `/api/secrets/${encodeURIComponent(id)}/prepare`,
    payload,
  );
}

export function burnSecret(id: string, payload: AuthRequest): Promise<BurnedSecretResponse> {
  return apiRequest<BurnedSecretResponse>(
    `/api/secrets/${encodeURIComponent(id)}/burn`,
    payload,
  );
}
