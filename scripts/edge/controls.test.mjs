import { test } from 'node:test';
import assert from 'node:assert/strict';
import { attribution } from './attribution.mjs';
import { Reputation, levelFor, trap } from './reputation.mjs';
import { Proofs, proofValid } from './verification.mjs';

test('only configured hops establish visitor identity and exemptions', () => {
  const identify = attribution({
    CERBERUS_TRUSTED_PROXIES: '10.1.0.0/16',
    CERBERUS_ALLOWLIST: '8.8.8.0/24',
  });
  const request = (remoteAddress, headers = {}) => identify({ socket: { remoteAddress }, headers });
  const claim = { 'x-forwarded-for': '8.8.8.8', 'cf-connecting-ip': '8.8.8.8' };
  assert.equal(request('9.9.9.9', claim).allowed, false);
  assert.equal(request('10.1.1.1', { 'x-forwarded-for': '8.8.8.8, 9.9.9.9' }).allowed, false);
  for (const hop of ['198.51.100.1', '198.18.0.1', '192.168.1.1', 'invalid']) {
    assert.equal(request('10.1.1.1', { ...claim, 'x-forwarded-for': '8.8.8.8, ' + hop }).allowed, false);
  }
  assert.ok(request('10.1.1.1', { ...claim, 'x-forwarded-for': '172.67.179.173' }).allowed);
  assert.equal(request('10.1.1.1').key, 'unattributed');
  assert.equal(request('::ffff:9.9.9.9').key, request('9.9.9.9').key);
});

test('sliding window, decay and temporary containment use a controlled clock', () => {
  let now = 1;
  const table = new Reputation(2, true, () => now);
  const current = () => table.track({ key: 'visitor', network: 'group' });
  assert.deepEqual([current().limited(), current().limited(), current().limited()], [false, false, true]);
  current().add(8);
  assert.equal(levelFor(current().score).bits, 21);
  now += 600000;
  assert.equal(current().score, 4);
  assert.equal(current().limited(), false);
  for (const seconds of [3600, 86400, 604800]) {
    current().add(61);
    assert.equal(current().retry, seconds);
    now += seconds * 1000 + 1;
    assert.equal(current().blocked, false);
  }
  assert.ok(trap('/.env.local'));
  assert.equal(trap('/console/'), false);
});

test('proofs are time limited, bound to purpose and identity and consumed once', () => {
  let time = 0;
  const signer = new Proofs('a'.repeat(40), () => time);
  const ticket = signer.issue('challenge', 'session', 1, 30);
  assert.equal(signer.valid(ticket, 'pass', 'session', 1), false);
  assert.equal(signer.valid(ticket, 'challenge', 'other', 1), false);
  assert.equal(signer.valid(ticket, 'challenge', 'session', 2), false);
  assert.equal(signer.valid(ticket, 'challenge', 'session', 1, true), true);
  assert.equal(signer.valid(ticket, 'challenge', 'session', 1, true), false);
  const pass = signer.issue('pass', 'session', 1, 30);
  time += 30001;
  assert.equal(signer.valid(pass, 'pass', 'session', 1), false);
  assert.equal(proofValid(ticket, 'invalid', 10), false);
});

test('a full reputation table evicts idle rows instead of sharing one bannable overflow row', () => {
  let now = 1;
  const table = new Reputation(100, true, () => now, 2);
  const visit = (key) => table.track({ key, network: 'net-' + key });
  visit('a');
  now += 10;
  visit('b').add(61);
  now += 10;
  // Full: "a" is the oldest row that is not banned, so it is evicted and "c" gets its own row.
  visit('c');
  assert.equal(table.clients.has('a'), false);
  assert.equal(table.clients.has('overflow'), false);
  assert.equal(visit('b').blocked, true);
  // When every row is banned, newcomers share "overflow", which is scored but never banned.
  visit('c').add(61);
  const overflow = visit('d');
  assert.ok(table.clients.has('overflow'));
  overflow.add(200);
  assert.equal(visit('e').blocked, false);
  assert.ok(visit('e').score >= 60);
});

test('spent proofs are bounded per identity, so one client cannot lock everyone out', () => {
  const signer = new Proofs('a'.repeat(40));
  const spend = (identity) => signer.valid(signer.issue('challenge', identity, 1, 600), 'challenge', identity, 1, true);
  let accepted = 0;
  for (let i = 0; i < 100; i += 1) if (spend('attacker')) accepted += 1;
  assert.equal(accepted, 64);
  assert.equal(spend('visitor'), true);
});
