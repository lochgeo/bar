/**
 * Shared limits and format constants.
 *
 * Keep these values conservative and identical on the client and server.
 */

export const FORMAT_VERSION = 1 as const;

export const ID_BYTES = 16;
export const ID_PATTERN = /^[A-Za-z0-9_-]{22}$/;

export const LINK_KEY_BYTES = 32;
export const SALT_BYTES = 16;
export const IV_BYTES = 12;
export const VERIFIER_BYTES = 32;
export const READ_TOKEN_BYTES = 32;
export const GCM_TAG_BYTES = 16;

/**
 * Interactive-login Argon2id defaults. 64 MiB / t=3 / p=1 is comfortably above
 * the OWASP minimum (19 MiB / t=2 / p=1) while staying usable on phones.
 */
export const ARGON2_DEFAULT = {
  memoryKiB: 65536,
  iterations: 3,
  parallelism: 1,
} as const;

/**
 * Bounds are enforced both when creating a vault and when a recipient opens
 * one. They stop a tampered server response from making a browser allocate
 * absurd amounts of memory.
 */
export const ARGON2_LIMITS = {
  memoryKiB: { min: 19456, max: 262144 },
  iterations: { min: 2, max: 10 },
  parallelism: { min: 1, max: 4 },
} as const;

export const MIN_EXPIRY_SECONDS = 60;
export const MAX_EXPIRY_SECONDS = 30 * 24 * 60 * 60;

export const MAX_SECRET_BYTES = 16 * 1024;
export const MAX_PASSPHRASE_LENGTH = 256;
export const MIN_PASSPHRASE_LENGTH = 8;

export const MAX_RECIPIENT_IDS = 50;
export const MAX_RECIPIENT_ID_LENGTH = 254;

/** Large enough for a maximum-size secret plus envelope and recipient list. */
export const MAX_JSON_BODY_BYTES = 64 * 1024;
