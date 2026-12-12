import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  fingerprintFinding,
  LinearIssuesAdapter,
  renderTicketMarkdown,
  ResendEmailAdapter,
  isEmailAddress,
  SlackNotifyAdapter,
  type FindingTicket,
} from '../dist/index.js';

// Synthetic AWS-shaped key, split so repository secret scanners do not report it.
const FAKE_AWS_KEY = 'AKIA' + 'ABCDEFGHIJKLMNOP';

const ticket: FindingTicket = {
  fingerprint: fingerprintFinding(['NO_RESTRICTED_DATA_EXTERNAL_TRANSFER', 'e-1', 'e-2']),
  severity: 'P1',
  title: 'support-agent → report-exporter → external-report-sink',
  summary: 'Um agente de suporte alcança dados de pagamento e um destino externo.',
  details: ['Política violada: NO_RESTRICTED_DATA_EXTERNAL_TRANSFER', 'token leak ghp_abcdefghijklmnopqrstuvwxyz0123456789'],
};

/** Minimal Linear GraphQL fake: remembers issues by description and records every call. */
function fakeLinear() {
  const issues: Array<{ id: string; identifier: string; url: string; title: string; description: string; priority: number }> = [];
  const calls: Array<{ query: string; variables: Record<string, any>; auth: string | null }> = [];
  const fetchImpl = (async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    const auth = new Headers(init.headers).get('authorization');
    calls.push({ query: body.query, variables: body.variables, auth });
    const json = (data: unknown) => new Response(JSON.stringify({ data }), { status: 200 });
    if (body.query.includes('FindIssue')) {
      return json({ issues: { nodes: issues.filter((i) => i.description.includes(body.variables.marker)) } });
    }
    if (body.query.includes('CreateIssue')) {
      const n = issues.length + 1;
      const issue = { id: `id-${n}`, identifier: `SEC-${n}`, url: `https://linear.app/x/issue/SEC-${n}`, ...body.variables.input };
      issues.push(issue);
      return json({ issueCreate: { success: true, issue: { id: issue.id, identifier: issue.identifier, url: issue.url } } });
    }
    if (body.query.includes('CreateComment') || body.query.includes('MoveIssue')) {
      return json({ commentCreate: { success: true }, issueUpdate: { success: true } });
    }
    if (body.query.includes('OpenTasks')) {
      return json({ issues: { nodes: issues.map((i) => ({ ...i, state: { name: 'Triage' } })) } });
    }
    return new Response(JSON.stringify({ errors: [{ message: 'unknown query' }] }), { status: 400 });
  }) as typeof fetch;
  return { issues, calls, fetchImpl };
}

test('Linear: one issue per fingerprint, comments afterwards, priority from severity, secrets redacted', async () => {
  const linear = fakeLinear();
  const adapter = new LinearIssuesAdapter({ apiKey: 'lin_api_test', teamId: 'team-1', reviewStateId: 'state-review', fetchImpl: linear.fetchImpl });
  assert.equal(adapter.state, 'CONFIGURED');

  const first = await adapter.upsert(ticket);
  assert.equal(first.state, 'SENT');
  assert.ok(first.state === 'SENT' && first.action === 'created');
  assert.equal(linear.issues.length, 1);
  assert.equal(linear.issues[0].priority, 2);
  assert.ok(linear.issues[0].title.startsWith('[P1] '));
  assert.ok(linear.issues[0].description.includes(`sk-fp:${ticket.fingerprint}`));
  assert.ok(!linear.issues[0].description.includes('ghp_abcdefghijklmnopqrstuvwxyz0123456789'));
  assert.equal(linear.calls[0].auth, 'lin_api_test');

  const second = await adapter.upsert(ticket);
  assert.ok(second.state === 'SENT' && second.action === 'commented');
  assert.equal(linear.issues.length, 1);

  const verified = await adapter.markVerified(ticket.fingerprint, 'verificada');
  assert.equal(verified.state, 'SENT');
  assert.ok(linear.calls.some((c) => c.query.includes('MoveIssue') && c.variables.input.stateId === 'state-review'));

  const open = await adapter.listOpen();
  assert.equal(open.tasks[0].fingerprint, ticket.fingerprint);
});

test('Linear redacts titles before truncation and sanitizes follow-up comments', async () => {
  const linear = fakeLinear();
  const adapter = new LinearIssuesAdapter({ apiKey: 'test', teamId: 'team', fetchImpl: linear.fetchImpl });
  const marker = 'ghp_' + 'a'.repeat(36);
  await adapter.upsert({ ...ticket, title: 'x'.repeat(217) + ' ' + marker });
  assert.match(linear.issues[0].title, /REDACTED/);
  assert.ok(!linear.issues[0].title.includes(marker.slice(0, 12)));
  await adapter.upsert(ticket, marker);
  assert.match(linear.calls.at(-1)?.variables.input.body, /REDACTED/);
});

test('Linear reports a rejected issue transition as an error', async () => {
  const linear = fakeLinear();
  const adapter = new LinearIssuesAdapter({
    apiKey: 'test', teamId: 'team', reviewStateId: 'review',
    fetchImpl: async (url, init) => String(init?.body).includes('MoveIssue')
      ? Response.json({ data: { issueUpdate: { success: false } } })
      : linear.fetchImpl(url, init),
  });
  await adapter.upsert(ticket);
  assert.equal((await adapter.markVerified(ticket.fingerprint, 'review')).state, 'ERROR');
});

test('Linear and Slack stay NOT_CONFIGURED without credentials and never call the network', async () => {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response('{}');
  }) as typeof fetch;
  assert.deepEqual(await new LinearIssuesAdapter({ fetchImpl }).upsert(ticket), { state: 'NOT_CONFIGURED' });
  assert.deepEqual(await new SlackNotifyAdapter({ fetchImpl }).notifyFinding(ticket), { state: 'NOT_CONFIGURED' });
  assert.equal(called, false);
});

test('API errors surface as ERROR instead of throwing, and endpoints must be https', async () => {
  const failing = (async () => new Response(JSON.stringify({ errors: [{ message: 'Authentication required' }] }), { status: 401 })) as typeof fetch;
  const result = await new LinearIssuesAdapter({ apiKey: 'x', teamId: 't', fetchImpl: failing }).upsert(ticket);
  assert.equal(result.state, 'ERROR');
  assert.throws(() => new LinearIssuesAdapter({ endpoint: 'http://169.254.169.254/graphql' }), /https/);
  assert.throws(() => new SlackNotifyAdapter({ endpoint: 'file:///etc/passwd' }), /https/);
});

test('Slack: bot token goes in the header only and the text is redacted', async () => {
  let sent: { auth: string | null; body: any } | undefined;
  const fetchImpl = (async (_url: string, init: RequestInit) => {
    sent = { auth: new Headers(init.headers).get('authorization'), body: JSON.parse(String(init.body)) };
    return new Response(JSON.stringify({ ok: true }));
  }) as typeof fetch;
  const slack = new SlackNotifyAdapter({ botToken: 'xoxb-test-token', channelId: 'C123', fetchImpl });
  const result = await slack.notifyFinding({ ...ticket, summary: 'chave ' + FAKE_AWS_KEY + ' vazou' }, 'https://linear.app/x/issue/SEC-1');
  assert.equal(result.state, 'SENT');
  assert.equal(sent?.auth, 'Bearer xoxb-test-token');
  assert.equal(sent?.body.channel, 'C123');
  assert.ok(!String(sent?.body.text).includes(FAKE_AWS_KEY));
  assert.ok(String(sent?.body.text).includes('SEC-1'));
  assert.ok(renderTicketMarkdown(ticket).includes('revisão humana obrigatória'));
});

test('Slack retries failed alerts, coalesces concurrent calls and skips only successful deliveries', async () => {
  let attempts = 0;
  const slack = new SlackNotifyAdapter({
    botToken: 'test', channelId: 'alerts',
    fetchImpl: async () => Response.json({ ok: ++attempts > 1 }),
  });
  assert.equal((await slack.notifyFinding(ticket)).state, 'ERROR');
  const results = await Promise.all([slack.notifyFinding(ticket), slack.notifyFinding(ticket)]);
  assert.deepEqual(results.map((r) => r.state), ['SENT', 'SENT']);
  assert.equal((await slack.notifyFinding(ticket)).state, 'SKIPPED');
  assert.equal(attempts, 2);
  assert.equal((await slack.notifyFinding({ ...ticket, fingerprint: fingerprintFinding(['other']) })).state, 'SENT');
  assert.equal(attempts, 3);
});

test('Resend email: one email per finding, idempotency key, redaction, retry after failure', async () => {
  const sent: Array<{ auth: string | null; key: string | null; body: any }> = [];
  let failNext = true;
  const fetchImpl = (async (url: string, init: RequestInit) => {
    assert.equal(url, 'https://api.resend.com/emails');
    const headers = new Headers(init.headers);
    if (failNext) {
      failNext = false;
      return new Response(JSON.stringify({ name: 'rate_limit_exceeded', message: 'Too many requests' }), { status: 429 });
    }
    sent.push({ auth: headers.get('authorization'), key: headers.get('idempotency-key'), body: JSON.parse(String(init.body)) });
    return new Response(JSON.stringify({ id: `email-${sent.length}` }), { status: 200 });
  }) as typeof fetch;
  const email = new ResendEmailAdapter({
    apiKey: 're_test_key', from: 'PatchCat <alertas@scriptkitty.test>', to: ['seguranca@empresa.test'], fetchImpl,
  });
  assert.equal(email.state, 'CONFIGURED');
  const leaky = { ...ticket, title: 'rota\r\nBcc: atacante@evil.test', summary: 'chave ' + FAKE_AWS_KEY + ' vazou' };

  const failed = await email.notifyFinding(leaky, 'https://linear.app/x/issue/SEC-1');
  assert.equal(failed.state, 'ERROR');
  const ok = await email.notifyFinding(leaky, 'https://linear.app/x/issue/SEC-1');
  assert.equal(ok.state, 'SENT');
  assert.deepEqual(await email.notifyFinding(leaky), { state: 'SKIPPED' });
  assert.equal(sent.length, 1);

  const [first] = sent;
  assert.equal(first.auth, 'Bearer re_test_key');
  assert.equal(first.key, `finding-${ticket.fingerprint}`);
  assert.deepEqual(first.body.to, ['seguranca@empresa.test']);
  assert.ok(!/[\r\n]/.test(first.body.subject));
  assert.ok(!JSON.stringify(first.body).includes(FAKE_AWS_KEY));
  assert.ok(first.body.text.includes('SEC-1'));
  assert.ok(!first.body.html.includes('<script'));

  const verified = await email.notifyVerified('rota corrigida', 'rotas 1 → 0', 'https://linear.app/x/issue/SEC-1');
  assert.equal(verified.state, 'SENT');
  assert.ok(sent[1].key?.startsWith('verified-'));
});

test('Resend email stays NOT_CONFIGURED without key, sender or valid recipients, and needs https', async () => {
  let called = false;
  const fetchImpl = (async () => {
    called = true;
    return new Response('{}');
  }) as typeof fetch;
  assert.equal(new ResendEmailAdapter({ from: 'a@b.test', to: ['c@d.test'], fetchImpl }).state, 'NOT_CONFIGURED');
  assert.equal(new ResendEmailAdapter({ apiKey: 'k', to: ['c@d.test'], fetchImpl }).state, 'NOT_CONFIGURED');
  assert.equal(new ResendEmailAdapter({ apiKey: 'k', from: 'a@b.test', to: ['not-an-address'], fetchImpl }).state, 'NOT_CONFIGURED');
  assert.equal(new ResendEmailAdapter({ apiKey: 'k', from: 'a@b.test', to: Array(51).fill('c@d.test'), fetchImpl }).state, 'NOT_CONFIGURED');
  assert.deepEqual(await new ResendEmailAdapter({ fetchImpl }).notifyFinding(ticket), { state: 'NOT_CONFIGURED' });
  assert.equal(called, false);
  assert.equal(isEmailAddress('PatchCat <alertas@scriptkitty.test>'), true);
  assert.equal(isEmailAddress('x\r\nBcc: y@z.test'), false);
  assert.equal(isEmailAddress('ops@mail.scriptkitty.test'), true);
  assert.equal(isEmailAddress('a@b..test'), false);
  // ReDoS regression (CodeQL js/polynomial-redos): the payloads CodeQL reported must fail fast.
  const started = performance.now();
  for (const prefix of ['!@!.', '! <!@!.']) {
    assert.equal(isEmailAddress(prefix + '!.'.repeat(150) + '"'), false);
    assert.equal(isEmailAddress(prefix + '!.'.repeat(50_000) + '"'), false);
  }
  assert.ok(performance.now() - started < 200, 'email validation must stay linear');
  assert.throws(() => new ResendEmailAdapter({ endpoint: 'http://api.resend.com/emails' }), /https/);
});

test('Email address validation stays linear on adversarial input (CodeQL js/polynomial-redos)', () => {
  const started = performance.now();
  assert.equal(isEmailAddress('! <!@!.' + '!.'.repeat(50_000)), false);
  assert.equal(isEmailAddress('!@!.' + '!.'.repeat(50_000)), false);
  assert.ok(performance.now() - started < 100);
  assert.equal(isEmailAddress('a@-b.co'), false);
  assert.equal(isEmailAddress('<a@b.co>'), false);
});
