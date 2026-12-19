import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync, type StatementSync } from 'node:sqlite';
import type { VaultMode } from '../shared/crypto.ts';

export interface NewSecretRow {
  id: string;
  version: number;
  mode: VaultMode;
  salt: Uint8Array;
  kdf_memory_kib: number | null;
  kdf_iterations: number | null;
  kdf_parallelism: number | null;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  verifier: Uint8Array;
  token_hash: Uint8Array;
  requires_recipient: number;
  created_at: number;
  expires_at: number;
}

export interface SecretRow extends NewSecretRow {
  mode: VaultMode;
}

type DbRow = Record<string, unknown>;

function toUint8Array(value: unknown, column: string): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  throw new Error(`Unexpected SQLite value for ${column}`);
}

function readRow(row: DbRow | undefined): SecretRow | undefined {
  if (!row) {
    return undefined;
  }
  const mode = row.mode === 'passphrase' ? 'passphrase' : 'link';
  return {
    id: String(row.id),
    version: Number(row.version),
    mode,
    salt: toUint8Array(row.salt, 'salt'),
    kdf_memory_kib: row.kdf_memory_kib === null ? null : Number(row.kdf_memory_kib),
    kdf_iterations: row.kdf_iterations === null ? null : Number(row.kdf_iterations),
    kdf_parallelism: row.kdf_parallelism === null ? null : Number(row.kdf_parallelism),
    iv: toUint8Array(row.iv, 'iv'),
    ciphertext: toUint8Array(row.ciphertext, 'ciphertext'),
    verifier: toUint8Array(row.verifier, 'verifier'),
    token_hash: toUint8Array(row.token_hash, 'token_hash'),
    requires_recipient: Number(row.requires_recipient),
    created_at: Number(row.created_at),
    expires_at: Number(row.expires_at),
  };
}

/**
 * SQLite persistence. The database holds ciphertext plus key-confirmation and
 * capability hashes. It never receives a link key, read token, passphrase,
 * plaintext secret, or raw recipient ID.
 */
export class SecretStore {
  private readonly db: DatabaseSync;
  private readonly getStmt: StatementSync;
  private readonly insertStmt: StatementSync;
  private readonly insertRecipientStmt: StatementSync;
  private readonly hasRecipientStmt: StatementSync;
  private readonly countRecipientsStmt: StatementSync;
  private readonly deleteStmt: StatementSync;
  private readonly deleteExpiredStmt: StatementSync;

  constructor(db: DatabaseSync) {
    this.db = db;

    // DELETE journal + secure_delete overwrite deleted cells instead of
    // leaving old ciphertext behind in free pages. FULL sync keeps burn/delete
    // durable across crashes. WAL is deliberately not used.
    this.db.exec(`
      PRAGMA foreign_keys = ON;
      PRAGMA secure_delete = ON;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = DELETE;

      CREATE TABLE IF NOT EXISTS secrets (
        id TEXT PRIMARY KEY,
        version INTEGER NOT NULL,
        mode TEXT NOT NULL CHECK (mode IN ('link', 'passphrase')),
        salt BLOB NOT NULL,
        kdf_memory_kib INTEGER,
        kdf_iterations INTEGER,
        kdf_parallelism INTEGER,
        iv BLOB NOT NULL,
        ciphertext BLOB NOT NULL,
        verifier BLOB NOT NULL,
        token_hash BLOB NOT NULL,
        requires_recipient INTEGER NOT NULL CHECK (requires_recipient IN (0, 1)),
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_secrets_expires_at ON secrets (expires_at);

      CREATE TABLE IF NOT EXISTS secret_recipients (
        secret_id TEXT NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
        recipient_hash BLOB NOT NULL,
        PRIMARY KEY (secret_id, recipient_hash)
      ) WITHOUT ROWID;
    `);

    this.getStmt = this.db.prepare('SELECT * FROM secrets WHERE id = ?');
    this.insertStmt = this.db.prepare(`
      INSERT INTO secrets (
        id, version, mode, salt,
        kdf_memory_kib, kdf_iterations, kdf_parallelism,
        iv, ciphertext, verifier, token_hash,
        requires_recipient, created_at, expires_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    this.insertRecipientStmt = this.db.prepare(
      'INSERT INTO secret_recipients (secret_id, recipient_hash) VALUES (?, ?)',
    );
    this.hasRecipientStmt = this.db.prepare(
      'SELECT 1 AS found FROM secret_recipients WHERE secret_id = ? AND recipient_hash = ?',
    );
    this.countRecipientsStmt = this.db.prepare(
      'SELECT COUNT(*) AS count FROM secret_recipients WHERE secret_id = ?',
    );
    this.deleteStmt = this.db.prepare('DELETE FROM secrets WHERE id = ?');
    this.deleteExpiredStmt = this.db.prepare('DELETE FROM secrets WHERE expires_at <= ?');
  }

  transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Preserve the original error.
      }
      throw error;
    }
  }

  getRow(id: string): SecretRow | undefined {
    const row = this.getStmt.get(id) as DbRow | undefined;
    return readRow(row);
  }

  insertSecret(row: NewSecretRow, recipientHashes: readonly Uint8Array[]): void {
    this.transaction(() => {
      this.insertStmt.run(
        row.id,
        row.version,
        row.mode,
        row.salt,
        row.kdf_memory_kib,
        row.kdf_iterations,
        row.kdf_parallelism,
        row.iv,
        row.ciphertext,
        row.verifier,
        row.token_hash,
        row.requires_recipient,
        row.created_at,
        row.expires_at,
      );
      for (const hash of recipientHashes) {
        this.insertRecipientStmt.run(row.id, hash);
      }
    });
  }

  hasRecipient(id: string, recipientHash: Uint8Array): boolean {
    const row = this.hasRecipientStmt.get(id, recipientHash) as DbRow | undefined;
    return Boolean(row);
  }

  countRecipients(id: string): number {
    const row = this.countRecipientsStmt.get(id) as DbRow | undefined;
    return row ? Number(row.count) : 0;
  }

  deleteRow(id: string): boolean {
    const result = this.deleteStmt.run(id);
    return Number(result.changes) > 0;
  }

  deleteExpired(nowMs: number): number {
    const result = this.deleteExpiredStmt.run(nowMs);
    return Number(result.changes);
  }

  close(): void {
    this.db.close();
  }
}

export function openStore(dbPath: string): SecretStore {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(resolve(dbPath)), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  return new SecretStore(db);
}
