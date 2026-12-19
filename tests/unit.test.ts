import { describe, expect, it } from 'vitest';
import { MAX_RECIPIENT_IDS } from '../shared/constants.ts';
import {
  normalizeRecipientId,
  parseRecipientList,
  splitRecipientInput,
  ValidationError,
} from '../shared/validation.ts';
import {
  CUSTOM_UNIT_SECONDS,
  expiryPresetSeconds,
  formatBytes,
  formatExactDate,
  formatRecipientCount,
  formatRemaining,
  recipientCountHint,
} from '../src/lib/format.ts';

describe('recipient input helpers', () => {
  it('splits on commas, semicolons and newlines while preserving inner spaces', () => {
    expect(splitRecipientInput('alex@acme.com, sam@acme.com\njo@acme.com; team user')).toEqual([
      'alex@acme.com',
      'sam@acme.com',
      'jo@acme.com',
      'team user',
    ]);
    expect(splitRecipientInput('  ,,;\n ')).toEqual([]);
  });

  it('normalizes with NFKC, trims and lowercases', () => {
    expect(normalizeRecipientId('  ＡＬＥＸ@Acme.com  ')).toBe('alex@acme.com');
    expect(normalizeRecipientId('\tSam@ACME.com\n')).toBe('sam@acme.com');
  });

  it('deduplicates normalized IDs and preserves first-seen order', () => {
    expect(
      parseRecipientList(['Alex@Acme.com', '  alex@acme.com ', 'SAM@acme.com', '', '  ']),
    ).toEqual(['alex@acme.com', 'sam@acme.com']);
  });

  it('rejects non-string, too-long, control-character and excessive recipient lists', () => {
    expect(() => parseRecipientList([123])).toThrow(ValidationError);
    expect(() => parseRecipientList(['x'.repeat(255)])).toThrow(ValidationError);
    expect(() => parseRecipientList(['line\nbreak'])).toThrow(ValidationError);
    expect(() => parseRecipientList(['null\u0000byte'])).toThrow(ValidationError);
    expect(() =>
      parseRecipientList(Array.from({ length: MAX_RECIPIENT_IDS + 1 }, (_, i) => `user${i}`)),
    ).toThrow(ValidationError);

    // Exactly the limit is allowed; duplicates do not count toward it.
    const max = Array.from({ length: MAX_RECIPIENT_IDS }, (_, i) => `User${i}@acme.com`);
    expect(parseRecipientList([...max, ...max.map((value) => value.toUpperCase())])).toHaveLength(
      MAX_RECIPIENT_IDS,
    );
  });
});

describe('formatting helpers', () => {
  it('formats byte counts for the secret counter', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1023)).toBe('1023 B');
    expect(formatBytes(1024)).toBe('1.0 KB');
    expect(formatBytes(9 * 1024)).toBe('9.0 KB');
    expect(formatBytes(16 * 1024)).toBe('16 KB');
  });

  it('formats countdowns across minute, hour and day boundaries', () => {
    expect(formatRemaining(-5)).toBe('00:00');
    expect(formatRemaining(0)).toBe('00:00');
    expect(formatRemaining(59)).toBe('00:59');
    expect(formatRemaining(60)).toBe('01:00');
    expect(formatRemaining(3599)).toBe('59:59');
    expect(formatRemaining(3600)).toBe('1h 00m 00s');
    expect(formatRemaining(3661)).toBe('1h 01m 01s');
    expect(formatRemaining(86_400)).toBe('1d 0h');
    expect(formatRemaining(90_000)).toBe('1d 1h');
    expect(formatRemaining(7 * 86_400)).toBe('7d 0h');
  });

  it('formats recipient summaries and expiry presets', () => {
    expect(formatRecipientCount(0)).toBe('Anyone with the link');
    expect(formatRecipientCount(1)).toBe('1 listed ID');
    expect(formatRecipientCount(3)).toBe('3 listed IDs');
    expect(recipientCountHint(0)).toContain('Leave empty');
    expect(recipientCountHint(1)).toContain('1 recipient ID allowed');
    expect(recipientCountHint(2)).toContain('2 recipient IDs allowed');
    expect(CUSTOM_UNIT_SECONDS).toEqual({ minutes: 60, hours: 3600, days: 86_400 });
    expect(expiryPresetSeconds('15m')).toBe(900);
    expect(expiryPresetSeconds('1h')).toBe(3600);
    expect(expiryPresetSeconds('1d')).toBe(86_400);
    expect(expiryPresetSeconds('7d')).toBe(604_800);
    expect(expiryPresetSeconds('custom')).toBeNull();
  });

  it('falls back gracefully for an invalid date and formats a valid one', () => {
    expect(formatExactDate('not-a-date')).toBe('not-a-date');
    const formatted = formatExactDate('2026-12-19T00:00:00.000Z');
    expect(formatted.length).toBeGreaterThan(5);
    expect(formatted).not.toContain('Invalid');
  });
});
