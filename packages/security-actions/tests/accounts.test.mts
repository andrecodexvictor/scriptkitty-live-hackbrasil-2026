import assert from 'node:assert/strict';
import { test } from 'node:test';
import { AccountError, AccountService } from '../dist/index.js';

const SECRET = 'portal-test-secret-with-at-least-32-characters';

function service(t, { emailStatus = 200 } = {}) {
  const emails = [];
  const clock = { value: new Date('2026-12-14T12:00:00.000Z') };
  const accounts = new AccountService({
    dbPath: ':memory:', secret: SECRET, publicBaseUrl: 'https://kitty.example.com',
    email: { apiKey: 're_test_key_used_only_in_tests', from: 'ScriptKitty <conta@example.com>' },
    now: () => clock.value,
    fetchImpl: async (_url, init) => {
      emails.push(JSON.parse(init.body));
      return new Response(JSON.stringify({ id: 'email_1' }), { status: emailStatus });
    },
  });
  t.after(() => accounts.close());
  const link = () => /\/conta\/entrar\/([0-9a-f-]{36})\/([A-Za-z0-9_-]{43})/.exec(emails.at(-1).text).slice(1);
  return { accounts, emails, clock, link };
}

test('members belong to one customer and the list is bounded', (t) => {
  const { accounts } = service(t);
  assert.deepEqual(accounts.addMember('acme', ' Ana@Acme.example '), { email: 'ana@acme.example', tenantId: 'acme' });
  accounts.addMember('acme', 'ana@acme.example');
  assert.deepEqual(accounts.listMembers('acme'), ['ana@acme.example']);
  assert.throws(() => accounts.addMember('globex', 'ana@acme.example'), (error) => error instanceof AccountError && error.code === 'CONFLICT');
  assert.throws(() => accounts.addMember('acme', 'not-an-email'), AccountError);
  assert.throws(() => accounts.addMember('../etc', 'x@acme.example'), AccountError);
  for (let i = 0; i < 9; i += 1) accounts.addMember('acme', `p${i}@acme.example`);
  assert.throws(() => accounts.addMember('acme', 'extra@acme.example'), (error) => error.code === 'LIMIT_EXCEEDED');
  assert.deepEqual(accounts.listMembers('globex'), []);
});

test('a sign-in link is emailed only to members, works once and expires', async (t) => {
  const { accounts, emails, clock, link } = service(t);
  accounts.addMember('acme', 'ana@acme.example');

  await accounts.requestLogin('stranger@elsewhere.example');
  await accounts.requestLogin('not-an-email');
  assert.equal(emails.length, 0);

  await accounts.requestLogin('ANA@acme.example');
  assert.deepEqual(emails[0].to, ['ana@acme.example']);
  const [id, token] = link();
  assert.equal(accounts.loginLinkValid(id, 'A'.repeat(43)), false);
  assert.equal(accounts.redeemLogin(id, 'A'.repeat(43)), null);
  // Checking the link (what opening the page does) does not consume it.
  assert.equal(accounts.loginLinkValid(id, token), true);
  assert.equal(accounts.loginLinkValid(id, token), true);

  const opened = accounts.redeemLogin(id, token);
  assert.equal(opened.maxAgeSeconds, 12 * 3600);
  assert.equal(accounts.redeemLogin(id, token), null);
  assert.equal(accounts.loginLinkValid(id, token), false);

  const session = accounts.session(opened.sessionToken);
  assert.equal(session.email, 'ana@acme.example');
  assert.equal(session.tenantId, 'acme');
  assert.match(session.csrf, /^[A-Za-z0-9_-]{32}$/);
  assert.equal(accounts.session('B'.repeat(43)), null);
  assert.equal(accounts.session(undefined), null);

  // At most three links per window; a fourth request sends nothing.
  await accounts.requestLogin('ana@acme.example');
  await accounts.requestLogin('ana@acme.example');
  await accounts.requestLogin('ana@acme.example');
  assert.equal(emails.length, 3);

  // An unused link stops working after 15 minutes, a session after 12 hours.
  const [lateId, lateToken] = link();
  clock.value = new Date('2026-12-14T12:16:00.000Z');
  assert.equal(accounts.redeemLogin(lateId, lateToken), null);
  clock.value = new Date('2026-12-15T00:00:01.000Z');
  assert.equal(accounts.session(opened.sessionToken), null);
});

test('removing a member ends their sessions; signing out ends one', async (t) => {
  const { accounts, link } = service(t);
  accounts.addMember('acme', 'ana@acme.example');
  accounts.addMember('acme', 'bia@acme.example');
  const open = async (email) => {
    await accounts.requestLogin(email);
    return accounts.redeemLogin(...link()).sessionToken;
  };
  const ana = await open('ana@acme.example');
  const bia = await open('bia@acme.example');
  accounts.endSession(bia);
  assert.equal(accounts.session(bia), null);
  assert.notEqual(accounts.session(ana), null);

  await accounts.requestLogin('ana@acme.example');
  const pending = link();
  assert.equal(accounts.removeMember('globex', 'ana@acme.example'), false);
  assert.equal(accounts.removeMember('acme', 'ana@acme.example'), true);
  assert.equal(accounts.session(ana), null);
  assert.equal(accounts.redeemLogin(...pending), null);
});

test('a failed email leaves no usable link, and a short secret or plain http is refused', async (t) => {
  const { accounts, emails } = service(t, { emailStatus: 500 });
  accounts.addMember('acme', 'ana@acme.example');
  await accounts.requestLogin('ana@acme.example');
  const [id, token] = /\/conta\/entrar\/([0-9a-f-]{36})\/([A-Za-z0-9_-]{43})/.exec(emails[0].text).slice(1);
  assert.equal(accounts.loginLinkValid(id, token), false);
  const base = { dbPath: ':memory:', email: { apiKey: 'k', from: 'a@b.co' } };
  assert.throws(() => new AccountService({ ...base, secret: 'short', publicBaseUrl: 'https://x.example' }), /32/);
  assert.throws(() => new AccountService({ ...base, secret: SECRET, publicBaseUrl: 'http://x.example' }), /https/);
});
