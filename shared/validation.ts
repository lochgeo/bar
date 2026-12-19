import { MAX_RECIPIENT_ID_LENGTH, MAX_RECIPIENT_IDS } from './constants.ts';

export class ValidationError extends Error {
  readonly field: string;

  constructor(field: string, message: string) {
    super(message);
    this.name = 'ValidationError';
    this.field = field;
  }
}

/**
 * Recipient IDs are compared case-insensitively after Unicode compatibility
 * normalization, so "Alex@Acme.com" and " alex@acme.com " are the same ID.
 * The same function runs in the browser and on the server.
 */
export function normalizeRecipientId(raw: string): string {
  return raw.normalize('NFKC').trim().toLowerCase();
}

/**
 * Parse recipient IDs typed into a single field. Commas, semicolons and line
 * breaks separate IDs. Spaces inside an ID are preserved.
 */
export function splitRecipientInput(input: string): string[] {
  return input
    .split(/[\n,;]+/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

/**
 * Validate and deduplicate a list of recipient IDs. Empty items are ignored.
 * Returns normalized IDs in first-seen order.
 */
export function parseRecipientList(values: readonly unknown[]): string[] {
  const unique = new Set<string>();

  for (const value of values) {
    if (typeof value !== 'string') {
      throw new ValidationError('recipients', 'Recipient IDs must be text.');
    }

    const normalized = normalizeRecipientId(value);
    if (normalized.length === 0) {
      continue;
    }

    if (normalized.length > MAX_RECIPIENT_ID_LENGTH) {
      throw new ValidationError(
        'recipients',
        `Each recipient ID must be ${MAX_RECIPIENT_ID_LENGTH} characters or fewer.`,
      );
    }

    // Control characters are never meaningful in a user ID and make logs and
    // UI confusing.
    if (/[\u0000-\u001f\u007f]/.test(normalized)) {
      throw new ValidationError('recipients', 'Recipient IDs cannot contain control characters.');
    }

    unique.add(normalized);
    if (unique.size > MAX_RECIPIENT_IDS) {
      throw new ValidationError('recipients', `Add at most ${MAX_RECIPIENT_IDS} recipient IDs.`);
    }
  }

  return [...unique];
}
