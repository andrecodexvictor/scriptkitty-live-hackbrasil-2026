import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ActionEngineError, createSecurityActionRuntime, PlanLedger, RESPONSE_REVIEW_LIMITS, reviewResponseFields } from '../dist/index.js';

const review = (responseFields, route = {}) =>
  reviewResponseFields([{ path: '/api/pedidos/:id', methods: ['GET'], authenticated: true, ...route, responseFields }]);
const found = (responseFields, route) => review(responseFields, route).findings.map(({ severity, kind, field }) => [severity, kind, field]);

test('a route that returns a CPF is reported with the route, the field and what to do', () => {
  const result = review(['id', 'status', 'total', 'cliente.nome', 'cliente.cpf']);
  assert.equal(result.status, 'EXPOSURE_FOUND');
  assert.deepEqual(result.counts, { CRITICAL: 0, HIGH: 0, ATTENTION: 1, VERIFY: 0 });
  assert.deepEqual(result.findings, [{
    severity: 'ATTENTION', path: '/api/pedidos/:id', methods: ['GET'], field: 'cliente.cpf', kind: 'cpf', access: 'LOGIN_REQUIRED',
    basis: 'FIELD_NAME', message: 'GET /api/pedidos/:id returns a CPF in "cliente.cpf".',
    recommendation: 'Remove it if the screen does not use it; if it does, mask it and return it only to its owner.',
  }]);
});

test('severity follows the data and who can call the route; an undeclared login counts as public', () => {
  for (const authenticated of [false, undefined]) {
    assert.deepEqual(found(['cpf', 'email', 'diagnostico'], { authenticated }), [
      ['HIGH', 'cpf', 'cpf'], ['HIGH', 'email', 'email'], ['HIGH', 'health', 'diagnostico'],
    ]);
  }
  assert.equal(review(['cpf'], { authenticated: undefined }).findings[0].access, 'NOT_DECLARED');
  assert.deepEqual(found(['telefone', 'cardNumber', 'senhaHash', 'cvv2']), [
    ['CRITICAL', 'password', 'senhaHash'], ['CRITICAL', 'card_security_code', 'cvv2'], ['HIGH', 'card_number', 'cardNumber'], ['ATTENTION', 'phone', 'telefone'],
  ]);
});

test('names are read in camelCase, snake_case, kebab-case, with accents, lists and generic leaves', () => {
  const cases = {
    customerCPF: 'cpf', CPFCliente: 'cpf', cpf_cnpj: 'cpf', 'itens[].comprador.cpf': 'cpf', 'cpf.numero': 'cpf', 'numero-cartao': 'card_number',
    'cartao.numero': 'card_number', apikey: 'secret', api_key: 'secret', clientSecret: 'secret', 'password.hash': 'password', senha: 'password',
    refreshToken: 'session_token', 'número_documento': 'identity_document', dataNascimento: 'birth_date', chavePix: 'bank_account',
    'prontuário.notas': 'health', orientacaoSexual: 'special_category', salario: 'income', birth: 'birth_date',
    encryptedSeed: 'secret', otpHash: 'secret', tokenHash: 'secret', certPfxEnc: 'secret', panelToken: 'unclear', salt: 'unclear', emailAddress: 'email', 'e-mail': 'email',
  };
  for (const [field, kind] of Object.entries(cases)) assert.equal(review([field]).findings[0]?.kind, kind, field);
  // An address is one finding, not one per line of it.
  assert.deepEqual(found(['cliente.endereco.rua', 'cliente.endereco.cep']), [['ATTENTION', 'address', 'cliente.endereco']]);
});

test('look-alike names are not reported', () => {
  const harmless = [
    'id', 'status', 'hasPassword', 'passwordUpdatedAt', 'emailVerified', 'cpfValidado', 'nextPageToken', 'csrfToken', 'pricePerToken', 'apiKeyName', 'tokenSymbol', 'totalTokens',
    'walletAddress', 'contractAddress', 'ipAddress', 'publicKey', 'accessKeyId', 'recipe', 'organization', 'panel', 'energia', 'receptor', 'trace', 'cardTitle',
  ];
  const result = review(harmless);
  assert.deepEqual(result.findings, []);
  assert.equal(result.status, 'NO_KNOWN_PATTERN');
});

test('a token is expected where it is issued and critical anywhere else', () => {
  assert.deepEqual(found(['accessToken'], { path: '/auth/login', methods: ['POST'], authenticated: false })[0][0], 'ATTENTION');
  assert.deepEqual(found(['apiKey'], { path: '/api-keys', methods: ['POST'] })[0][0], 'ATTENTION');
  assert.deepEqual(found(['apiKey'], { path: '/api-keys' })[0][0], 'CRITICAL');
  assert.deepEqual(found(['accessToken'])[0][0], 'CRITICAL');
  assert.deepEqual(found(['passwordHash'], { path: '/auth/login', methods: ['POST'] })[0][0], 'CRITICAL');
});

test('a vague name or an object without its fields asks for a check, never passes', () => {
  assert.deepEqual(found(['documento', 'token', 'cliente']), [
    ['VERIFY', 'unclear', 'documento'], ['VERIFY', 'unclear', 'token'], ['VERIFY', 'unclear', 'cliente'],
  ]);
  assert.equal(review(['documento']).status, 'REVIEW_NEEDED');
  assert.deepEqual(found(['cliente', 'cliente.nome']), []);
  assert.deepEqual(found(['loja.telefone'], { authenticated: false }), [['VERIFY', 'phone', 'loja.telefone']]);
  const empty = review([]);
  assert.equal(empty.status, 'REVIEW_NEEDED');
  assert.deepEqual(empty.routesWithoutFields, ['/api/pedidos/:id']);
});

test('the caller can say what a field holds, and every silenced field is listed', () => {
  const declared = review([{ name: 'documento', contains: 'cpf' }]);
  assert.deepEqual(declared.findings.map(({ kind, basis }) => [kind, basis]), [['cpf', 'DECLARED_BY_CALLER']]);
  const quiet = review([{ name: 'cpf', masked: true }, 'cartaoMascarado', { name: 'token', contains: 'not_sensitive' }, { name: 'cardNumber', masked: true }, 'cpfMasked']);
  assert.deepEqual(quiet.findings, []);
  assert.deepEqual(quiet.notAlerted.map(({ field, reason }) => [field, reason]), [
    ['cpf', 'MASKED'], ['token', 'DECLARED_NOT_SENSITIVE'], ['cardNumber', 'MASKED'], ['cpfMasked', 'MASKED'],
  ]);
  assert.deepEqual(found([{ name: 'senha', masked: true }]), [['CRITICAL', 'password', 'senha']]);
});

test('the MCP tool: only for customers, refuses values without echo, keeps the locks and stays fast at the limit', async (t) => {
  const setup = (options) => {
    const runtime = createSecurityActionRuntime({ publicDemo: true, plans: new PlanLedger({ assignments: { acme: 'team' } }), ...options });
    t.after(() => runtime.close());
    return runtime.engine;
  };
  const id = 'security.routes.review_responses';
  assert.equal(setup({}).getCapability(id), undefined);

  const engine = setup({ customerInventories: true });
  const call = (input, scopes = ['security:analyze']) =>
    engine.invoke(id, input, { principal: { principalId: 'key:acme', tenantId: 'acme', roles: ['oauth-client'], scopes } });
  const route = (responseFields, extra = {}) => ({ path: '/api/pedidos/:id', methods: ['GET'], authenticated: true, responseFields, ...extra });

  const result = await call({ inventoryId: 'loja', routes: [route(['cliente.cpf'], { kind: 'api' })] });
  assert.equal(result.findings[0].kind, 'cpf');
  assert.equal(result.stored, false);
  for (const lock of ['autoApplyAllowed', 'mergeAllowed', 'deployAllowed', 'externalExecution']) assert.equal(result[lock], false);

  const refused = [
    [route(['111.444.777-35'])], [route(['ana@exemplo.com'])], [route(['cpf: 11144477735'])], [route([{ name: 'cpf', value: '11144477735' }])],
    [route(['cpf'], { sample: '11144477735' })], [],
    Array.from({ length: RESPONSE_REVIEW_LIMITS.maxRoutes + 1 }, () => route(['id'])),
    Array.from({ length: 26 }, () => route(Array.from({ length: 200 }, (_, i) => 'campo' + i))),
  ];
  for (const routes of refused) {
    await assert.rejects(call({ inventoryId: 'loja', routes }), (error) => {
      assert.ok(error instanceof ActionEngineError, String(error));
      assert.equal(error.code, 'INPUT_INVALID');
      assert.doesNotMatch((error.publicMessage ?? '') + error.message, /111|ana@/);
      return true;
    });
  }
  await assert.rejects(call({ inventoryId: 'loja', routes: [route(['id'])] }, ['security:read']), (error) => error.code === 'FORBIDDEN');

  const started = performance.now();
  const many = await call({ inventoryId: 'loja', routes: Array.from({ length: 25 }, () => route(Array.from({ length: 200 }, (_, i) =>
    i === 199 ? 'senha' : `${'a'.repeat(140)}${i}.cpf`))) });
  assert.ok(performance.now() - started < 3_000);
  assert.equal(many.counts.ATTENTION, 25 * 199);
  assert.equal(many.truncated, true);
  assert.equal(many.findings.length, RESPONSE_REVIEW_LIMITS.maxFindings);
  assert.ok(many.findings.slice(0, 25).every((finding) => finding.severity === 'CRITICAL'));
});
