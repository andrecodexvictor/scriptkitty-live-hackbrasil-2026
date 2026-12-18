/**
 * @file packages/company-context/src/at-rest.ts
 * @description Encryption of customer content before it is written to disk. A store that receives
 * an AtRestCipher seals every payload column with AES-256-GCM; the columns used to find a row
 * (tenant, ids, hashes, dates, status) stay readable so queries keep working.
 *
 * A sealed value is `skv1:<keyId>:<base64(iv | tag | ciphertext)>`. The context given to seal()
 * is authenticated with the value, so a sealed payload copied to another tenant's row, or to
 * another table, does not open.
 */

import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto';

const PREFIX = 'skv1:';
const HKDF_SALT = 'scriptkitty-at-rest-v1';
export const AT_REST_SECRET_MIN_LENGTH = 32;

export type AtRestErrorCode = 'KEY_INVALID' | 'KEY_MISSING' | 'KEY_UNKNOWN' | 'SEALED_VALUE_INVALID';

export class AtRestError extends Error {
  constructor(readonly code: AtRestErrorCode, message: string) {
    super(`${code}: ${message}`);
    this.name = 'AtRestError';
  }
}

export interface AtRestCipherOptions {
  /** At least 32 characters. Losing it makes every sealed value unreadable. */
  secret: string;
  /** Secrets used before a rotation: they still open old values, never seal new ones. */
  previousSecrets?: readonly string[];
}

export interface AtRestCipher {
  /** Short public identifier of the key that seals new values. */
  readonly keyId: string;
  seal(plain: string, context: string): string;
  open(sealed: string, context: string): string;
  /** True when the value was sealed by a key other than the current one. */
  needsReseal(sealed: string): boolean;
}

interface Key { id: string; bytes: Buffer }

function deriveKey(secret: string, label: string): Key {
  if (typeof secret !== 'string' || secret.length < AT_REST_SECRET_MIN_LENGTH) {
    throw new AtRestError('KEY_INVALID', `${label} must contain at least ${AT_REST_SECRET_MIN_LENGTH} characters.`);
  }
  const bytes = Buffer.from(hkdfSync('sha256', secret, HKDF_SALT, 'payloads', 32));
  const id = createHash('sha256').update(HKDF_SALT).update(bytes).digest('hex').slice(0, 12);
  return { id, bytes };
}

export function isSealed(value: string): boolean {
  return value.startsWith(PREFIX);
}

function keyIdOf(sealed: string): string {
  const end = sealed.indexOf(':', PREFIX.length);
  if (end === -1) throw new AtRestError('SEALED_VALUE_INVALID', 'The stored value is not in the expected format.');
  return sealed.slice(PREFIX.length, end);
}

export function createAtRestCipher(options: AtRestCipherOptions): AtRestCipher {
  const current = deriveKey(options.secret, 'The data encryption secret');
  const keys = new Map<string, Buffer>([[current.id, current.bytes]]);
  for (const previous of options.previousSecrets ?? []) {
    const key = deriveKey(previous, 'A previous data encryption secret');
    if (!keys.has(key.id)) keys.set(key.id, key.bytes);
  }
  return {
    keyId: current.id,
    seal(plain, context) {
      const iv = randomBytes(12);
      const cipher = createCipheriv('aes-256-gcm', current.bytes, iv);
      cipher.setAAD(Buffer.from(context, 'utf8'));
      const body = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
      return `${PREFIX}${current.id}:${Buffer.concat([iv, cipher.getAuthTag(), body]).toString('base64')}`;
    },
    open(sealed, context) {
      if (!isSealed(sealed)) throw new AtRestError('SEALED_VALUE_INVALID', 'The stored value is not sealed.');
      const keyId = keyIdOf(sealed);
      const key = keys.get(keyId);
      if (!key) throw new AtRestError('KEY_UNKNOWN', `No configured secret opens values sealed by key ${keyId}.`);
      const raw = Buffer.from(sealed.slice(PREFIX.length + keyId.length + 1), 'base64');
      if (raw.length < 28) throw new AtRestError('SEALED_VALUE_INVALID', 'The stored value is truncated.');
      try {
        const decipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12));
        decipher.setAAD(Buffer.from(context, 'utf8'));
        decipher.setAuthTag(raw.subarray(12, 28));
        return Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]).toString('utf8');
      } catch {
        // Wrong context, a modified value or a damaged row: never return partial plaintext.
        throw new AtRestError('SEALED_VALUE_INVALID', 'The stored value failed its integrity check.');
      }
    },
    needsReseal(sealed) {
      return keyIdOf(sealed) !== current.id;
    },
  };
}

/** Seals when a cipher is configured; without one the value is stored as it is. */
export function sealWith(cipher: AtRestCipher | undefined, plain: string, context: string): string {
  return cipher ? cipher.seal(plain, context) : plain;
}

/**
 * Reads a stored value. Plain values written before encryption was turned on are still read; a
 * sealed value without a cipher is an error, never an empty result.
 */
export function openWith(cipher: AtRestCipher | undefined, stored: string, context: string): string {
  if (!isSealed(stored)) return stored;
  if (!cipher) throw new AtRestError('KEY_MISSING', 'This database holds encrypted values and no data encryption secret is configured.');
  return cipher.open(stored, context);
}

/** Minimal database surface used to seal rows that are still plain. */
export interface AtRestDatabase {
  exec(sql: string): void;
  prepare(sql: string): { all(...params: unknown[]): unknown[]; run(...params: unknown[]): unknown };
}

export interface AtRestColumn {
  table: string;
  column: string;
  /** Column holding the tenant that owns the row. */
  tenantColumn: string;
  /** Builds the same context the store uses when it writes this column. */
  context: (tenantId: string) => string;
}

/**
 * Seals every value of the given columns that is still plain or was sealed by a previous key.
 * Returns how many values were rewritten. Table and column names come from the stores, never
 * from input.
 */
export function sealStoredColumns(db: AtRestDatabase, cipher: AtRestCipher, columns: readonly AtRestColumn[]): number {
  let rewritten = 0;
  for (const { table, column, tenantColumn, context } of columns) {
    const rows = db
      .prepare(`SELECT rowid AS id, ${tenantColumn} AS tenant, ${column} AS value FROM ${table} WHERE ${column} NOT LIKE ?`)
      .all(`${PREFIX}${cipher.keyId}:%`) as Array<{ id: number; tenant: string; value: string }>;
    if (rows.length === 0) continue;
    const update = db.prepare(`UPDATE ${table} SET ${column} = ? WHERE rowid = ?`);
    db.exec('BEGIN IMMEDIATE');
    try {
      for (const row of rows) {
        const plain = isSealed(row.value) ? cipher.open(row.value, context(row.tenant)) : row.value;
        update.run(cipher.seal(plain, context(row.tenant)), row.id);
        rewritten += 1;
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }
  }
  if (rewritten > 0) scrubFreePages(db);
  return rewritten;
}

/** Removes the copies left in free pages and in the write-ahead log after a rewrite or a delete. */
export function scrubFreePages(db: AtRestDatabase): void {
  db.exec('PRAGMA secure_delete = ON');
  db.exec('VACUUM');
  try {
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
  } catch {
    // Not in WAL mode: nothing to truncate.
  }
}
