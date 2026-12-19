import { argon2id } from 'hash-wasm';
import {
  ARGON2_DEFAULT,
  ARGON2_LIMITS,
  FORMAT_VERSION,
  GCM_TAG_BYTES,
  ID_BYTES,
  ID_PATTERN,
  IV_BYTES,
  LINK_KEY_BYTES,
  MAX_SECRET_BYTES,
  READ_TOKEN_BYTES,
  SALT_BYTES,
  VERIFIER_BYTES,
} from './constants.ts';

/**
 * BAR vault format v1
 * ===================
 *
 * Sender's browser:
 *   1. Generates a random 256-bit link key K_link and puts it in the URL
 *      fragment (#k=...). Browsers never send fragments to the server.
 *   2. If a passphrase is set, derives K_pass = Argon2id(passphrase, salt).
 *      Otherwise K_pass is 32 zero bytes (and the mode is bound as "link").
 *   3. Derives K_enc and a public verifier with HKDF-SHA-256 from
 *      IKM = K_link || K_pass, using a random salt and a context string that
 *      binds format version, secret ID, mode, salt and Argon2 parameters.
 *   4. Encrypts the secret with AES-256-GCM. The header/context is the AAD.
 *   5. Derives a read token from K_link alone. The server stores only
 *      SHA-256(read token). The token authorizes prepare/burn but cannot be
 *      reversed into K_link or K_enc.
 *
 * Recipient's browser:
 *   1. Reads K_link from the fragment and computes the read token.
 *   2. Sends the read token (+ optional recipient ID) to the server and gets
 *      back the public verifier and header. The server has not served the
 *      ciphertext yet, so a wrong passphrase does NOT burn the secret.
 *   3. Derives K_enc and verifier locally. A mismatch stops before burn.
 *   4. Matches -> asks the server to burn. The server atomically deletes the
 *      row and returns the ciphertext once. The browser decrypts locally.
 */

export type VaultMode = 'link' | 'passphrase';

export interface KdfParams {
  name: 'argon2id';
  memoryKiB: number;
  iterations: number;
  parallelism: number;
}

export interface VaultHeader {
  v: 1;
  id: string;
  mode: VaultMode;
  salt: string;
  kdf: KdfParams | null;
}

/** What the browser sends to POST /api/secrets and what the server validates. */
export interface WireEnvelope {
  v: 1;
  mode: VaultMode;
  salt: string;
  kdf: KdfParams | null;
  iv: string;
  ciphertext: string;
}

export interface SealedVault {
  id: string;
  /** Base64url-encoded 256-bit link key. Goes in the URL fragment only. */
  key: string;
  header: VaultHeader;
  envelope: WireEnvelope;
  /** Public key-confirmation value, safe to store on the server. */
  verifier: string;
  /** SHA-256 of the read token. The raw token never leaves the browser on create. */
  tokenHash: string;
}

export type VaultErrorCode =
  | 'invalid_header'
  | 'invalid_envelope'
  | 'invalid_kdf'
  | 'invalid_encoding'
  | 'invalid_id'
  | 'invalid_key'
  | 'invalid_token'
  | 'secret_empty'
  | 'secret_too_large'
  | 'webcrypto_unavailable'
  | 'decrypt_failed'
  | 'decode_failed'
  | 'passphrase_required';

export class VaultError extends Error {
  readonly code: VaultErrorCode;

  constructor(code: VaultErrorCode, message: string) {
    super(message);
    this.name = 'VaultError';
    this.code = code;
  }
}

const encoder = new TextEncoder();
const strictDecoder = new TextDecoder('utf-8', { fatal: true });
const ZERO_KEY_BYTES = new Uint8Array(32);
const B64U_PATTERN = /^[A-Za-z0-9_-]+$/;

type Bytes = Uint8Array<ArrayBuffer>;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getCrypto(): Crypto {
  const webCrypto = globalThis.crypto;
  if (!webCrypto || typeof webCrypto.getRandomValues !== 'function') {
    throw new VaultError(
      'webcrypto_unavailable',
      'This browser does not expose Web Crypto. Open BAR over HTTPS or localhost in a current browser.',
    );
  }
  return webCrypto;
}

function getSubtle(): SubtleCrypto {
  const subtle = getCrypto().subtle;
  if (!subtle) {
    throw new VaultError(
      'webcrypto_unavailable',
      'This browser does not expose Web Crypto. Open BAR over HTTPS or localhost in a current browser.',
    );
  }
  return subtle;
}

function toBytes(bytes: Uint8Array): Bytes {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy;
}

function concatBytes(...parts: Uint8Array[]): Bytes {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function randomBytes(length: number): Bytes {
  const out = new Uint8Array(length);
  getCrypto().getRandomValues(out);
  return out;
}

export function bytesToB64u(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    const chunk = bytes.subarray(offset, offset + chunkSize);
    binary += String.fromCharCode(...chunk);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

/**
 * Strictly decode canonical, unpadded base64url. Rejects whitespace, padding,
 * non-canonical trailing bits and (optionally) unexpected lengths.
 */
export function parseB64u(value: unknown, expectedLength?: number): Bytes {
  if (typeof value !== 'string' || value.length === 0 || !B64U_PATTERN.test(value)) {
    throw new VaultError('invalid_encoding', 'Expected unpadded base64url text.');
  }
  if (value.length % 4 === 1) {
    throw new VaultError('invalid_encoding', 'Invalid base64url length.');
  }

  let padded = value.replace(/-/g, '+').replace(/_/g, '/');
  while (padded.length % 4 !== 0) {
    padded += '=';
  }

  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new VaultError('invalid_encoding', 'Invalid base64url text.');
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }

  // Re-encoding rejects alternate spellings of the same bytes (non-zero
  // padding bits), keeping all inputs canonical.
  if (bytesToB64u(bytes) !== value) {
    throw new VaultError('invalid_encoding', 'Non-canonical base64url text.');
  }
  if (expectedLength !== undefined && bytes.length !== expectedLength) {
    throw new VaultError('invalid_encoding', 'Unexpected decoded length.');
  }
  return bytes;
}

function parseCanonicalField(value: unknown, expectedLength: number, field: string): string {
  try {
    return bytesToB64u(parseB64u(value, expectedLength));
  } catch {
    throw new VaultError('invalid_header', `The ${field} field is invalid.`);
  }
}

function assertIntegerInRange(
  value: unknown,
  min: number,
  max: number,
  field: string,
): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
    throw new VaultError('invalid_kdf', `${field} must be an integer between ${min} and ${max}.`);
  }
  return value;
}

export function parseKdfParams(value: unknown): KdfParams {
  if (!isRecord(value) || value.name !== 'argon2id') {
    throw new VaultError('invalid_kdf', 'Only Argon2id is supported.');
  }
  return {
    name: 'argon2id',
    memoryKiB: assertIntegerInRange(
      value.memoryKiB,
      ARGON2_LIMITS.memoryKiB.min,
      ARGON2_LIMITS.memoryKiB.max,
      'Argon2id memory',
    ),
    iterations: assertIntegerInRange(
      value.iterations,
      ARGON2_LIMITS.iterations.min,
      ARGON2_LIMITS.iterations.max,
      'Argon2id iterations',
    ),
    parallelism: assertIntegerInRange(
      value.parallelism,
      ARGON2_LIMITS.parallelism.min,
      ARGON2_LIMITS.parallelism.max,
      'Argon2id parallelism',
    ),
  };
}

function parseMode(value: unknown): VaultMode {
  if (value !== 'link' && value !== 'passphrase') {
    throw new VaultError('invalid_header', 'Unknown vault mode.');
  }
  return value;
}

/** Validate and normalize an untrusted header received from the network. */
export function parseVaultHeader(value: unknown): VaultHeader {
  if (!isRecord(value)) {
    throw new VaultError('invalid_header', 'The vault header is missing.');
  }
  if (value.v !== FORMAT_VERSION) {
    throw new VaultError('invalid_header', 'Unsupported vault version.');
  }
  if (typeof value.id !== 'string' || !ID_PATTERN.test(value.id)) {
    throw new VaultError('invalid_header', 'The vault ID is invalid.');
  }

  let mode: VaultMode;
  try {
    mode = parseMode(value.mode);
  } catch {
    throw new VaultError('invalid_header', 'The vault mode is invalid.');
  }

  const salt = parseCanonicalField(value.salt, SALT_BYTES, 'salt');
  let kdf: KdfParams | null = null;

  if (mode === 'passphrase') {
    try {
      kdf = parseKdfParams(value.kdf);
    } catch (error) {
      if (error instanceof VaultError) {
        throw new VaultError('invalid_header', error.message);
      }
      throw error;
    }
  } else if (value.kdf !== null) {
    throw new VaultError('invalid_header', 'Link-only vaults cannot carry KDF parameters.');
  }

  return { v: FORMAT_VERSION, id: value.id, mode, salt, kdf };
}

/** Validate and normalize the envelope accepted by POST /api/secrets. */
export function parseWireEnvelope(value: unknown): WireEnvelope {
  if (!isRecord(value)) {
    throw new VaultError('invalid_envelope', 'The encrypted envelope is missing.');
  }
  if (value.v !== FORMAT_VERSION) {
    throw new VaultError('invalid_envelope', 'Unsupported envelope version.');
  }

  let mode: VaultMode;
  try {
    mode = parseMode(value.mode);
  } catch {
    throw new VaultError('invalid_envelope', 'The envelope mode is invalid.');
  }

  const salt = parseCanonicalField(value.salt, SALT_BYTES, 'salt');
  let kdf: KdfParams | null = null;
  if (mode === 'passphrase') {
    kdf = parseKdfParams(value.kdf);
  } else if (value.kdf !== null) {
    throw new VaultError('invalid_envelope', 'Link-only envelopes cannot carry KDF parameters.');
  }

  const iv = parseCanonicalField(value.iv, IV_BYTES, 'iv');

  let ciphertextBytes: Bytes;
  try {
    ciphertextBytes = parseB64u(value.ciphertext);
  } catch {
    throw new VaultError('invalid_envelope', 'The ciphertext is not valid base64url.');
  }
  if (
    ciphertextBytes.byteLength < GCM_TAG_BYTES + 1 ||
    ciphertextBytes.byteLength > MAX_SECRET_BYTES + GCM_TAG_BYTES
  ) {
    throw new VaultError('invalid_envelope', 'The ciphertext length is outside the allowed range.');
  }

  return {
    v: FORMAT_VERSION,
    mode,
    salt,
    kdf,
    iv,
    ciphertext: bytesToB64u(ciphertextBytes),
  };
}

/**
 * Canonical context string for a vault header. This is bound into HKDF info
 * and AES-GCM additional authenticated data, so changing the ID, mode, salt or
 * Argon2 parameters invalidates decryption.
 */
export function vaultContext(header: VaultHeader): string {
  const parts = [
    `v=${header.v}`,
    `id=${header.id}`,
    `mode=${header.mode}`,
    `salt=${header.salt}`,
  ];
  if (header.kdf) {
    parts.push(
      'kdf=argon2id',
      `m=${header.kdf.memoryKiB}`,
      `t=${header.kdf.iterations}`,
      `p=${header.kdf.parallelism}`,
    );
  }
  return parts.join('|');
}

function headerAad(header: VaultHeader): Bytes {
  return encoder.encode(`bar/v1/aad|${vaultContext(header)}`);
}

async function sha256(bytes: Uint8Array): Promise<Bytes> {
  const digest = await getSubtle().digest('SHA-256', toBytes(bytes));
  return new Uint8Array(digest);
}

async function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  length: number,
): Promise<Bytes> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey('raw', toBytes(ikm), 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toBytes(salt),
      info: toBytes(encoder.encode(info)),
    },
    baseKey,
    length * 8,
  );
  return new Uint8Array(bits);
}

/**
 * Derive the read token from the link key and vault ID only. It deliberately
 * does not depend on the header, because the recipient must present this token
 * before the server reveals the header and verifier.
 */
export async function deriveReadToken(keyBytes: Uint8Array, id: string): Promise<Bytes> {
  if (!ID_PATTERN.test(id)) {
    throw new VaultError('invalid_id', 'The vault ID is invalid.');
  }
  if (keyBytes.byteLength !== LINK_KEY_BYTES) {
    throw new VaultError('invalid_key', 'The link key must be 32 bytes.');
  }
  return hkdfSha256(
    keyBytes,
    encoder.encode('bar/v1/read-token'),
    `bar/v1/read-token|id=${id}`,
    READ_TOKEN_BYTES,
  );
}

/** Recipient-side helper: compute the base64url read token from #k=... */
export async function computeReadToken(keyB64u: string, id: string): Promise<string> {
  let keyBytes: Bytes;
  try {
    keyBytes = parseB64u(keyB64u, LINK_KEY_BYTES);
  } catch {
    throw new VaultError('invalid_key', 'The link key is invalid.');
  }
  return bytesToB64u(await deriveReadToken(keyBytes, id));
}

async function derivePassphraseKey(
  passphrase: string,
  salt: Uint8Array,
  kdf: KdfParams,
): Promise<Bytes> {
  const derived = await argon2id({
    password: passphrase,
    salt: toBytes(salt),
    parallelism: kdf.parallelism,
    iterations: kdf.iterations,
    memorySize: kdf.memoryKiB,
    hashLength: 32,
    outputType: 'binary',
  });
  return toBytes(derived);
}

async function deriveVaultKeysFromIkm(
  header: VaultHeader,
  ikm: Uint8Array,
): Promise<{ encryptionKey: Bytes; verifier: Bytes }> {
  const context = vaultContext(header);
  const salt = parseB64u(header.salt, SALT_BYTES);
  const encryptionKey = await hkdfSha256(
    ikm,
    salt,
    `bar/v1/encryption|${context}`,
    32,
  );
  const verifier = await hkdfSha256(ikm, salt, `bar/v1/verifier|${context}`, VERIFIER_BYTES);
  return { encryptionKey, verifier };
}

export interface SealSecretOptions {
  secret: string;
  /** Empty or omitted -> link-only mode. Never trimmed. */
  passphrase?: string;
  /** Optional caller-supplied vault ID (mainly for tests). */
  id?: string;
  /** Override Argon2 work factors (tests use the lower bound for speed). */
  kdf?: Partial<Pick<KdfParams, 'memoryKiB' | 'iterations' | 'parallelism'>>;
}

/**
 * Encrypt a secret in the browser and return everything needed to upload the
 * envelope and build the recipient link. The raw link key and read token are
 * returned only in memory; the server receives neither.
 */
export async function sealSecret(options: SealSecretOptions): Promise<SealedVault> {
  const secretBytes = encoder.encode(options.secret);
  if (secretBytes.byteLength === 0) {
    throw new VaultError('secret_empty', 'Enter the secret you want to protect.');
  }
  if (secretBytes.byteLength > MAX_SECRET_BYTES) {
    throw new VaultError('secret_too_large', 'The secret is larger than the 16 KB limit.');
  }

  const id = options.id ?? bytesToB64u(randomBytes(ID_BYTES));
  if (!ID_PATTERN.test(id)) {
    throw new VaultError('invalid_id', 'The vault ID is invalid.');
  }

  const passphrase = options.passphrase ?? '';
  const mode: VaultMode = passphrase.length > 0 ? 'passphrase' : 'link';

  let kdf: KdfParams | null = null;
  if (mode === 'passphrase') {
    kdf = parseKdfParams({
      name: 'argon2id',
      ...ARGON2_DEFAULT,
      ...(options.kdf ?? {}),
    });
  }

  const saltBytes = randomBytes(SALT_BYTES);
  const header: VaultHeader = {
    v: FORMAT_VERSION,
    id,
    mode,
    salt: bytesToB64u(saltBytes),
    kdf,
  };

  const linkKeyBytes = randomBytes(LINK_KEY_BYTES);
  let passphraseKey: Bytes = ZERO_KEY_BYTES;
  if (mode === 'passphrase' && kdf) {
    passphraseKey = await derivePassphraseKey(passphrase, saltBytes, kdf);
  }
  const ikm = concatBytes(linkKeyBytes, passphraseKey);
  if (mode === 'passphrase') {
    passphraseKey.fill(0);
  }

  const { encryptionKey, verifier } = await deriveVaultKeysFromIkm(header, ikm);
  ikm.fill(0);

  const iv = randomBytes(IV_BYTES);
  const subtle = getSubtle();
  const aesKey = await subtle.importKey(
    'raw',
    toBytes(encryptionKey),
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  );
  encryptionKey.fill(0);

  const ciphertextBuffer = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: toBytes(iv),
      additionalData: toBytes(headerAad(header)),
      tagLength: 128,
    },
    aesKey,
    toBytes(secretBytes),
  );
  const ciphertext = new Uint8Array(ciphertextBuffer);

  const readToken = await deriveReadToken(linkKeyBytes, id);
  const tokenHash = await sha256(readToken);
  readToken.fill(0);

  const envelope: WireEnvelope = {
    v: FORMAT_VERSION,
    mode,
    salt: header.salt,
    kdf,
    iv: bytesToB64u(iv),
    ciphertext: bytesToB64u(ciphertext),
  };

  return {
    id,
    key: bytesToB64u(linkKeyBytes),
    header,
    envelope,
    verifier: bytesToB64u(verifier),
    tokenHash: bytesToB64u(tokenHash),
  };
}

/**
 * Recipient-side key derivation. Call this before burning to compare the
 * returned verifier with the server's verifier; only burn if they match.
 */
export async function deriveVaultMaterial(
  header: VaultHeader,
  linkKeyB64u: string,
  passphrase = '',
): Promise<{ encryptionKey: Bytes; verifier: string }> {
  const parsedHeader = parseVaultHeader(header);
  let linkKeyBytes: Bytes;
  try {
    linkKeyBytes = parseB64u(linkKeyB64u, LINK_KEY_BYTES);
  } catch {
    throw new VaultError('invalid_key', 'The link key is missing or damaged.');
  }

  let passphraseKey: Bytes = ZERO_KEY_BYTES;
  if (parsedHeader.mode === 'passphrase') {
    if (!parsedHeader.kdf) {
      throw new VaultError('invalid_header', 'The vault is missing its KDF parameters.');
    }
    if (typeof passphrase !== 'string' || passphrase.length === 0) {
      throw new VaultError('passphrase_required', 'Enter the passphrase for this secret.');
    }
    passphraseKey = await derivePassphraseKey(
      passphrase,
      parseB64u(parsedHeader.salt, SALT_BYTES),
      parsedHeader.kdf,
    );
  }

  const ikm = concatBytes(linkKeyBytes, passphraseKey);
  if (parsedHeader.mode === 'passphrase') {
    passphraseKey.fill(0);
  }
  const { encryptionKey, verifier } = await deriveVaultKeysFromIkm(parsedHeader, ikm);
  ikm.fill(0);

  return { encryptionKey, verifier: bytesToB64u(verifier) };
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i += 1) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

/** Decrypt after the burn response arrives. Authenticates header + ciphertext. */
export async function decryptVault(
  header: VaultHeader,
  encryptionKey: Uint8Array,
  ivB64u: string,
  ciphertextB64u: string,
): Promise<Bytes> {
  const parsedHeader = parseVaultHeader(header);
  let iv: Bytes;
  let ciphertext: Bytes;
  try {
    iv = parseB64u(ivB64u, IV_BYTES);
    ciphertext = parseB64u(ciphertextB64u);
  } catch {
    throw new VaultError('decrypt_failed', "The secret couldn't be decrypted. The stored data may be damaged.");
  }
  if (ciphertext.byteLength < GCM_TAG_BYTES + 1) {
    throw new VaultError('decrypt_failed', "The secret couldn't be decrypted. The stored data may be damaged.");
  }

  const subtle = getSubtle();
  try {
    const aesKey = await subtle.importKey(
      'raw',
      toBytes(encryptionKey),
      { name: 'AES-GCM' },
      false,
      ['decrypt'],
    );
    const plaintext = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toBytes(iv),
        additionalData: toBytes(headerAad(parsedHeader)),
        tagLength: 128,
      },
      aesKey,
      toBytes(ciphertext),
    );
    return new Uint8Array(plaintext);
  } catch {
    throw new VaultError('decrypt_failed', "The secret couldn't be decrypted. The stored data may be damaged.");
  }
}

/** Strict UTF-8 decode of decrypted secret bytes. */
export function decodeSecretText(plaintext: Uint8Array): string {
  try {
    return strictDecoder.decode(plaintext);
  } catch {
    throw new VaultError('decode_failed', "The decrypted bytes aren't valid UTF-8 text.");
  }
}
