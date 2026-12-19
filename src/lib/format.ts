export type ExpiryPresetId = '15m' | '1h' | '1d' | '7d' | 'custom';
export type CustomUnit = 'minutes' | 'hours' | 'days';

export interface ExpiryPreset {
  id: Exclude<ExpiryPresetId, 'custom'>;
  label: string;
  seconds: number;
}

export const EXPIRY_PRESETS: readonly ExpiryPreset[] = [
  { id: '15m', label: '15 min', seconds: 15 * 60 },
  { id: '1h', label: '1 hour', seconds: 60 * 60 },
  { id: '1d', label: '1 day', seconds: 24 * 60 * 60 },
  { id: '7d', label: '7 days', seconds: 7 * 24 * 60 * 60 },
];

export const CUSTOM_UNIT_SECONDS: Record<CustomUnit, number> = {
  minutes: 60,
  hours: 60 * 60,
  days: 24 * 60 * 60,
};

export function formatBytes(byteCount: number): string {
  if (byteCount < 1024) {
    return `${byteCount} B`;
  }
  const kb = byteCount / 1024;
  return `${kb >= 10 ? Math.round(kb) : kb.toFixed(1)} KB`;
}

function pad2(value: number): string {
  return String(value).padStart(2, '0');
}

/**
 * Human-friendly countdown. Under an hour shows MM:SS; under a day shows
 * HH:MM:SS; longer durations show days and hours.
 */
export function formatRemaining(totalSeconds: number): string {
  const seconds = Math.max(0, Math.floor(totalSeconds));
  const days = Math.floor(seconds / 86400);
  if (days > 0) {
    const hours = Math.floor((seconds % 86400) / 3600);
    return `${days}d ${hours}h`;
  }
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const secs = seconds % 60;
  if (hours > 0) {
    return `${hours}h ${pad2(minutes)}m ${pad2(secs)}s`;
  }
  return `${pad2(minutes)}:${pad2(secs)}`;
}

export function formatExactDate(isoDate: string): string {
  const date = new Date(isoDate);
  if (Number.isNaN(date.getTime())) {
    return isoDate;
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: 'medium',
    timeStyle: 'short',
  }).format(date);
}

export function formatRecipientCount(count: number): string {
  if (count === 0) {
    return 'Anyone with the link';
  }
  return count === 1 ? '1 listed ID' : `${count} listed IDs`;
}

export function recipientCountHint(count: number): string {
  if (count === 0) {
    return 'Leave empty to let anyone with the link open it.';
  }
  return count === 1
    ? "1 recipient ID allowed. They'll be asked to enter it when opening."
    : `${count} recipient IDs allowed. They'll be asked to enter one when opening.`;
}

export function expiryPresetSeconds(id: ExpiryPresetId): number | null {
  const preset = EXPIRY_PRESETS.find((item) => item.id === id);
  return preset ? preset.seconds : null;
}
