import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { AtRestError, createAtRestCipher, isSealed, openWith, sealStoredColumns, sealWith } from '../dist/index.js';

const SECRET = 'data-encryption-test-secret-with-32-characters';
const OTHER = 'another-data-encryption-secret-with-32-chars!!';
const fails = (code) => (error) => error instanceof AtRestError && error.code === code;

test('a sealed value opens only with the same secret and the same context', () => {
  const cipher = createAtRestCipher({ secret: SECRET });
  const sealed = cipher.seal('{"node":"cofre"}', 'graphs/acme');
  assert.equal(isSealed(sealed), true);
  assert.doesNotMatch(sealed, /cofre/);
  assert.equal(cipher.open(sealed, 'graphs/acme'), '{"node":"cofre"}');
  assert.notEqual(cipher.seal('{"node":"cofre"}', 'graphs/acme'), sealed, 'each seal uses a fresh nonce');

  assert.throws(() => cipher.open(sealed, 'graphs/globex'), fails('SEALED_VALUE_INVALID'));
  assert.throws(() => createAtRestCipher({ secret: OTHER }).open(sealed, 'graphs/acme'), fails('KEY_UNKNOWN'));
  const body = sealed.slice(0, -6) + (sealed.at(-6) === 'A' ? 'B' : 'A') + sealed.slice(-5);
  assert.throws(() => cipher.open(body, 'graphs/acme'), fails('SEALED_VALUE_INVALID'));
  assert.throws(() => cipher.open('skv1:broken', 'graphs/acme'), fails('SEALED_VALUE_INVALID'));
});

test('a short secret is refused', () => {
  assert.throws(() => createAtRestCipher({ secret: 'short' }), fails('KEY_INVALID'));
  assert.throws(() => createAtRestCipher({ secret: SECRET, previousSecrets: ['short'] }), fails('KEY_INVALID'));
});

test('plain values written before encryption stay readable; a sealed value without a secret is an error', () => {
  const cipher = createAtRestCipher({ secret: SECRET });
  assert.equal(sealWith(undefined, '{"a":1}', 'c'), '{"a":1}');
  assert.equal(openWith(undefined, '{"a":1}', 'c'), '{"a":1}');
  assert.equal(openWith(cipher, '{"a":1}', 'c'), '{"a":1}');
  assert.throws(() => openWith(undefined, cipher.seal('{"a":1}', 'c'), 'c'), fails('KEY_MISSING'));
});

test('after a rotation the previous secret still opens old values and new values use the new one', () => {
  const before = createAtRestCipher({ secret: SECRET });
  const after = createAtRestCipher({ secret: OTHER, previousSecrets: [SECRET] });
  const old = before.seal('conteudo', 'c');
  assert.equal(after.open(old, 'c'), 'conteudo');
  assert.equal(after.needsReseal(old), true);
  assert.equal(after.needsReseal(after.seal('conteudo', 'c')), false);
  assert.notEqual(before.keyId, after.keyId);
});

test('stored columns are sealed once: plain rows and rows from a previous secret are rewritten', () => {
  const db = new DatabaseSync(':memory:');
  db.exec('CREATE TABLE items (tenant_id TEXT NOT NULL, payload TEXT NOT NULL)');
  const before = createAtRestCipher({ secret: SECRET });
  const context = (tenantId) => `items/${tenantId}`;
  db.prepare('INSERT INTO items VALUES (?, ?), (?, ?)').run('acme', '{"plain":true}', 'globex', before.seal('{"old":true}', context('globex')));
  const columns = [{ table: 'items', column: 'payload', tenantColumn: 'tenant_id', context }];

  const after = createAtRestCipher({ secret: OTHER, previousSecrets: [SECRET] });
  assert.equal(sealStoredColumns(db, after, columns), 2);
  assert.equal(sealStoredColumns(db, after, columns), 0);
  const rows = db.prepare('SELECT tenant_id, payload FROM items ORDER BY tenant_id').all();
  assert.deepEqual(rows.map((row) => after.open(row.payload, context(row.tenant_id))), ['{"plain":true}', '{"old":true}']);
  assert.equal(rows.every((row) => !after.needsReseal(row.payload)), true);

  // A value that no configured secret opens stops the rewrite and leaves the table as it was.
  const stranger = createAtRestCipher({ secret: 'a-third-secret-that-nobody-configured-here' });
  assert.throws(() => sealStoredColumns(db, stranger, columns), fails('KEY_UNKNOWN'));
  assert.deepEqual(db.prepare('SELECT payload FROM items ORDER BY tenant_id').all().map((row) => row.payload), rows.map((row) => row.payload));
  db.close();
});
