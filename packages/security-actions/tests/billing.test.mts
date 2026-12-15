import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  AccountService, AsaasClient, BillingError, BillingService, McpAccessStore, PlanLedger, normalizeCpfCnpj, priceBrl,
} from '../dist/index.js';

const SECRET = 'billing-test-secret-with-at-least-32-characters';
const SANDBOX_KEY = '$aact_hmlg_key_used_only_in_tests';
const CNPJ = '11.222.333/0001-81';

/** A stand-in for Asaas and Resend. Nothing leaves the process. */
function world(t, { asaasDown = false } = {}) {
  const directory = mkdtempSync(path.join(tmpdir(), 'scriptkitty-billing-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const state = { emails: [], customers: [], subscriptions: [], deleted: [], payments: new Map(), down: asaasDown, calls: [] };
  const clock = { value: new Date('2026-12-14T12:00:00.000Z') };
  const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const fetchImpl = async (url, init) => {
    const { hostname, pathname } = new URL(url);
    if (hostname === 'api.resend.com') { state.emails.push(JSON.parse(init.body)); return json({ id: 'email_1' }); }
    assert.equal(hostname, 'api-sandbox.asaas.com');
    assert.equal(init.headers.access_token, SANDBOX_KEY);
    state.calls.push(`${init.method} ${pathname}`);
    if (state.down) return json({ errors: [{ code: 'unavailable' }] }, 503);
    if (init.method === 'POST' && pathname === '/v3/customers') { state.customers.push(JSON.parse(init.body)); return json({ id: 'cus_000000000001' }); }
    if (init.method === 'POST' && pathname === '/v3/subscriptions') { state.subscriptions.push(JSON.parse(init.body)); return json({ id: 'sub_TEST0001' }); }
    if (init.method === 'DELETE' && pathname.startsWith('/v3/subscriptions/')) { state.deleted.push(pathname.split('/').pop()); return json({ deleted: true }); }
    if (init.method === 'GET' && pathname.startsWith('/v3/payments/')) {
      const payment = state.payments.get(pathname.split('/').pop());
      return payment ? json(payment) : json({ errors: [{ code: 'not_found' }] }, 404);
    }
    return json({}, 404);
  };
  const now = () => clock.value;
  const email = { apiKey: 're_test_key_used_only_in_tests', from: 'ScriptKitty <conta@example.com>' };
  const accounts = new AccountService({ dbPath: ':memory:', secret: SECRET, publicBaseUrl: 'https://kitty.example.com', email, fetchImpl, now });
  const store = new McpAccessStore({ dbPath: path.join(directory, 'access.json'), hashSecret: SECRET });
  const plans = new PlanLedger({});
  const billing = new BillingService({
    dbPath: ':memory:', secret: SECRET, publicBaseUrl: 'https://kitty.example.com', email,
    asaas: new AsaasClient({ apiKey: SANDBOX_KEY, fetchImpl }), accounts, store, plans, fetchImpl, now,
  });
  t.after(() => { billing.close(); accounts.close(); });
  const link = () => /\/assinar\/confirmar\/([0-9a-f-]{36})\/([A-Za-z0-9_-]{43})/.exec(state.emails.at(-1).text).slice(1);
  const form = (over = {}) => ({ company: 'Acme Pagamentos', cpfCnpj: CNPJ, email: 'ana@acme.example', planId: 'team', cycle: 'MONTHLY', acceptedTerms: true, ...over });
  const subscribe = async (over) => {
    await billing.startSignup(form(over));
    return billing.confirmSignup(...link());
  };
  const connection = (tenantId) => store.listConnections().find((item) => item.tenantId === tenantId);
  let seq = 0;
  const notify = (event, payment) => {
    if (payment) state.payments.set(payment.id, { subscription: 'sub_TEST0001', ...payment });
    seq += 1;
    return billing.handleWebhook({ id: `evt_${seq}`, event, ...(payment ? { payment: { id: payment.id, status: 'RECEIVED' } } : {}) });
  };
  return { state, clock, billing, accounts, store, plans, link, form, subscribe, connection, notify };
}

test('CPF and CNPJ are checked by their digits, including the alphanumeric CNPJ', () => {
  assert.equal(normalizeCpfCnpj('529.982.247-25'), '52998224725');
  assert.equal(normalizeCpfCnpj(CNPJ), '11222333000181');
  assert.equal(normalizeCpfCnpj('12.abc.345/01de-35'), '12ABC34501DE35');
  for (const bad of ['529.982.247-26', '11.222.333/0001-80', '111.111.111-11', '00000000000000', '12ABC34501DE36', '', 'x'.repeat(30), 42, null]) {
    assert.equal(normalizeCpfCnpj(bad), null, String(bad));
  }
  assert.equal(priceBrl('team', 'MONTHLY'), 490);
  assert.equal(priceBrl('team', 'YEARLY'), 4900);
  assert.equal(priceBrl('business', 'YEARLY'), 19900);
});

test('the Asaas client defaults to the sandbox and refuses a key from the other environment', () => {
  assert.equal(new AsaasClient({ apiKey: SANDBOX_KEY }).environment, 'sandbox');
  assert.throws(() => new AsaasClient({ apiKey: '$aact_prod_key_used_only_in_tests' }), /sandbox/);
  assert.throws(() => new AsaasClient({ apiKey: SANDBOX_KEY, environment: 'production' }), /production/);
});

test('nothing is created at Asaas or here until the email link is confirmed', async (t) => {
  const { state, billing, accounts, store, plans, link, form, connection } = world(t);
  for (const bad of [{ cpfCnpj: '11.222.333/0001-80' }, { email: 'nope' }, { planId: 'enterprise' }, { cycle: 'WEEKLY' }, { acceptedTerms: false }, { company: '<b>x</b>' }]) {
    await assert.rejects(billing.startSignup(form(bad)), (error) => error instanceof BillingError && error.code === 'INVALID_INPUT');
  }
  await billing.startSignup(form());
  assert.equal(state.emails.length, 1);
  assert.deepEqual(state.calls, []);
  assert.equal(store.listConnections().length, 0);

  const [id, token] = link();
  assert.equal(billing.signupPreview(id, 'A'.repeat(43)), null);
  const preview = billing.signupPreview(id, token);
  assert.deepEqual({ plan: preview.planId, value: preview.valueBrl, trial: preview.trialDays, due: preview.firstDueDate },
    { plan: 'team', value: 490, trial: 7, due: '2026-12-21' });
  assert.deepEqual(state.calls, []);

  const created = await billing.confirmSignup(id, token);
  assert.equal(created.status, 'TRIAL');
  assert.equal(created.environment, 'sandbox');
  assert.equal(await billing.confirmSignup(id, token), null);
  assert.deepEqual(state.customers[0], { name: 'Acme Pagamentos', cpfCnpj: '11222333000181', email: 'ana@acme.example', externalReference: created.tenantId });
  // The payer chooses Pix, boleto or card on the Asaas invoice; the first one is due when the trial ends.
  assert.deepEqual(state.subscriptions[0], {
    customer: 'cus_000000000001', value: 490, cycle: 'MONTHLY', nextDueDate: '2026-12-21',
    description: 'ScriptKitty Live · plano Time (mensal)', externalReference: created.tenantId, billingType: 'UNDEFINED',
  });
  assert.equal(connection(created.tenantId).status, 'active');
  assert.equal(plans.usage(created.tenantId).planId, 'team');
  assert.deepEqual(accounts.listMembers(created.tenantId), ['ana@acme.example']);
  assert.match(state.emails.at(-1).text, /\/conta\/entrar\//);
});

test('the Empresa plan gets 14 days and the yearly cycle pays ten months', async (t) => {
  const { state, subscribe } = world(t);
  const created = await subscribe({ planId: 'business', cycle: 'YEARLY' });
  assert.equal(created.valueBrl, 19900);
  assert.equal(created.trialEndsAt, '2026-12-28');
  assert.equal(state.subscriptions[0].cycle, 'YEARLY');
});

test('a second signup for the same email or document creates nothing and reveals nothing', async (t) => {
  const { state, billing, store, form, subscribe } = world(t);
  await subscribe();
  const before = { emails: state.emails.length, calls: state.calls.length };
  await billing.startSignup(form());
  assert.match(state.emails.at(-1).text, /\/conta\/entrar\//);
  await billing.startSignup(form({ email: 'outra@acme.example' }));
  assert.doesNotMatch(state.emails.at(-1).text, /\/assinar\/confirmar\//);
  assert.equal(state.emails.length, before.emails + 2);
  assert.equal(state.calls.length, before.calls);
  assert.equal(store.listConnections().length, 1);
});

test('when Asaas is unavailable the link stays usable and no account exists', async (t) => {
  const { state, billing, store, link, form } = world(t, { asaasDown: true });
  await billing.startSignup(form());
  const [id, token] = link();
  await assert.rejects(billing.confirmSignup(id, token), (error) => error.code === 'PROVIDER_FAILED');
  assert.equal(store.listConnections().length, 0);
  state.down = false;
  assert.equal((await billing.confirmSignup(id, token)).status, 'TRIAL');
});

test('payment state is read back from Asaas: paid activates, overdue past 7 days suspends, paying restores', async (t) => {
  const { state, clock, billing, subscribe, connection, notify } = world(t);
  const { tenantId } = await subscribe();

  assert.equal(await notify('PAYMENT_CREATED', { id: 'pay_0001', status: 'PENDING', dueDate: '2026-12-21', invoiceUrl: 'https://sandbox.asaas.com/i/0001' }), 'applied');
  assert.equal(billing.view(tenantId).invoiceUrl, 'https://sandbox.asaas.com/i/0001');
  // A forged body claiming payment changes nothing: Asaas still says PENDING.
  assert.equal(await notify('PAYMENT_RECEIVED', { id: 'pay_0001', status: 'PENDING', dueDate: '2026-12-21' }), 'applied');
  assert.equal(billing.view(tenantId).status, 'TRIAL');
  // An invoice link outside Asaas is never stored.
  await notify('PAYMENT_UPDATED', { id: 'pay_0001', status: 'PENDING', dueDate: '2026-12-21', invoiceUrl: 'https://evil.example/asaas.com' });
  assert.equal(billing.view(tenantId).invoiceUrl, null);
  // A payment of some other subscription is ignored.
  assert.equal(await notify('PAYMENT_RECEIVED', { id: 'pay_9999', status: 'RECEIVED', subscription: 'sub_OTHER001' }), 'ignored');

  assert.equal(await notify('PAYMENT_OVERDUE', { id: 'pay_0001', status: 'OVERDUE', dueDate: '2026-12-21' }), 'applied');
  assert.equal(billing.view(tenantId).status, 'OVERDUE');
  clock.value = new Date('2026-12-27T12:00:00.000Z');
  assert.deepEqual(billing.sweep(), []);
  assert.equal(connection(tenantId).status, 'active');
  clock.value = new Date('2026-12-28T12:00:00.000Z');
  assert.deepEqual(billing.sweep(), [tenantId]);
  assert.equal(billing.view(tenantId).status, 'SUSPENDED');
  assert.equal(connection(tenantId).status, 'suspended');

  assert.equal(await notify('PAYMENT_RECEIVED', { id: 'pay_0001', status: 'RECEIVED', dueDate: '2026-12-21' }), 'applied');
  assert.equal(billing.view(tenantId).status, 'ACTIVE');
  assert.equal(connection(tenantId).status, 'active');

  // The same event twice is applied once; a malformed one is refused.
  state.payments.set('pay_0002', { subscription: 'sub_TEST0001', id: 'pay_0002', status: 'OVERDUE', dueDate: '2027-01-21' });
  const event = { id: 'evt_same', event: 'PAYMENT_OVERDUE', payment: { id: 'pay_0002' } };
  assert.equal(await billing.handleWebhook(event), 'applied');
  assert.equal(await billing.handleWebhook(event), 'duplicate');
  await assert.rejects(billing.handleWebhook({ event: 'PAYMENT_RECEIVED' }), (error) => error.code === 'INVALID_INPUT');
  // If Asaas cannot be read the event is not recorded, so its retry is processed.
  state.down = true;
  await assert.rejects(billing.handleWebhook({ id: 'evt_retry', event: 'PAYMENT_RECEIVED', payment: { id: 'pay_0002' } }), (error) => error.code === 'PROVIDER_FAILED');
  state.down = false;
  state.payments.get('pay_0002').status = 'CONFIRMED';
  assert.equal(await billing.handleWebhook({ id: 'evt_retry', event: 'PAYMENT_RECEIVED', payment: { id: 'pay_0002' } }), 'applied');
  assert.equal(billing.view(tenantId).status, 'ACTIVE');
});

test('a payment does not undo a suspension made by the operator; refunds and cancellation end access', async (t) => {
  const { state, billing, store, subscribe, connection, notify } = world(t);
  const { tenantId } = await subscribe();
  store.setConnectionStatus(connection(tenantId).id, 'suspended');
  await notify('PAYMENT_RECEIVED', { id: 'pay_0001', status: 'RECEIVED' });
  assert.equal(billing.view(tenantId).status, 'ACTIVE');
  assert.equal(connection(tenantId).status, 'suspended');

  store.setConnectionStatus(connection(tenantId).id, 'active');
  await notify('PAYMENT_REFUNDED', { id: 'pay_0001', status: 'REFUNDED' });
  assert.equal(billing.view(tenantId).status, 'SUSPENDED');
  assert.equal(connection(tenantId).status, 'suspended');

  const cancelled = await billing.cancel(tenantId);
  assert.equal(cancelled.status, 'CANCELLED');
  assert.deepEqual(state.deleted, ['sub_TEST0001']);
  // Later payment events for a cancelled subscription change nothing.
  assert.equal(await notify('PAYMENT_RECEIVED', { id: 'pay_0003', status: 'RECEIVED' }), 'ignored');
  assert.equal(connection(tenantId).status, 'suspended');
  await assert.rejects(billing.cancel('nobody'), (error) => error.code === 'NOT_FOUND');
});

test('a subscription removed at Asaas ends access here', async (t) => {
  const { billing, subscribe, connection } = world(t);
  const { tenantId } = await subscribe();
  assert.equal(await billing.handleWebhook({ id: 'evt_del', event: 'SUBSCRIPTION_DELETED', subscription: { id: 'sub_TEST0001' } }), 'applied');
  assert.equal(billing.view(tenantId).status, 'CANCELLED');
  assert.equal(connection(tenantId).status, 'suspended');
});
