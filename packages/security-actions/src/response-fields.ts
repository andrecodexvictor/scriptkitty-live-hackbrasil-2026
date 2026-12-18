/**
 * @file packages/security-actions/src/response-fields.ts
 * @description Warns when a route of the customer declares a sensitive field in its response
 * ("GET /api/orders/:id returns a CPF"). It works only on field names, never on values, and is
 * deterministic. A clean result means "no known pattern in what was declared", never a pass:
 * a route or field left out is not reviewed, and the deployed route is never called.
 */

import { z } from 'zod/v3';

export const RESPONSE_REVIEW_LIMITS = Object.freeze({
  maxRoutes: 400, maxFieldsPerRoute: 200, maxFields: 5_000, maxFieldLength: 160, maxFindings: 500,
});

export const SENSITIVE_KINDS = [
  'password', 'secret', 'session_token', 'card_security_code', 'card_number', 'cpf', 'identity_document',
  'bank_account', 'health', 'special_category', 'birth_date', 'income', 'email', 'phone', 'address',
] as const;
export type SensitiveKind = (typeof SENSITIVE_KINDS)[number];

export const EXPOSURE_SEVERITIES = ['CRITICAL', 'HIGH', 'ATTENTION', 'VERIFY'] as const;
export type ExposureSeverity = (typeof EXPOSURE_SEVERITIES)[number];

// Names only: a segment starts with a letter, so a CPF, card number or email sent by mistake is refused.
const FIELD_PATTERN = /^[\p{L}_$][\p{L}\p{N}_$-]*(?:\[\])*(?:\.[\p{L}_$][\p{L}\p{N}_$-]*(?:\[\])*)*$/u;
const FieldNameSchema = z.string().min(1).max(RESPONSE_REVIEW_LIMITS.maxFieldLength).regex(FIELD_PATTERN);

export const ResponseRouteSchema = z
  .object({
    path: z.string().min(1).max(200).regex(/^\/(?!\/)[A-Za-z0-9._~\-/:]*$/),
    methods: z.array(z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])).min(1).max(7),
    kind: z.enum(['page', 'api', 'machine', 'health']).optional(),
    /** Left out means "not known", which is reviewed as a route anyone can call. */
    authenticated: z.boolean().optional(),
    responseFields: z
      .array(
        z.union([
          FieldNameSchema,
          z
            .object({
              name: FieldNameSchema,
              /** What the caller knows the field holds, when the name does not say it. */
              contains: z.enum([...SENSITIVE_KINDS, 'not_sensitive']).optional(),
              masked: z.boolean().optional(),
            })
            .strict(),
        ])
      )
      .max(RESPONSE_REVIEW_LIMITS.maxFieldsPerRoute),
  })
  .strict();
export type ResponseRoute = z.infer<typeof ResponseRouteSchema>;

const FindingSchema = z
  .object({
    severity: z.enum(EXPOSURE_SEVERITIES),
    path: z.string(),
    methods: z.array(z.string()),
    field: z.string(),
    kind: z.enum([...SENSITIVE_KINDS, 'unclear']),
    access: z.enum(['LOGIN_REQUIRED', 'PUBLIC', 'NOT_DECLARED']),
    basis: z.enum(['FIELD_NAME', 'DECLARED_BY_CALLER']),
    message: z.string(),
    recommendation: z.string(),
  })
  .strict();
export type ResponseFinding = z.infer<typeof FindingSchema>;

export const ResponseReviewSchema = z
  .object({
    status: z.enum(['EXPOSURE_FOUND', 'REVIEW_NEEDED', 'NO_KNOWN_PATTERN']),
    routeCount: z.number().int().positive(),
    fieldCount: z.number().int().nonnegative(),
    counts: z.object({ CRITICAL: z.number(), HIGH: z.number(), ATTENTION: z.number(), VERIFY: z.number() }).strict(),
    findings: z.array(FindingSchema),
    /** More findings than the answer carries; the most severe come first. */
    truncated: z.boolean(),
    /** Sensitive-looking fields that were not reported, and why, so a person can disagree. */
    notAlerted: z.array(
      z.object({ path: z.string(), field: z.string(), reason: z.enum(['MASKED', 'DECLARED_NOT_SENSITIVE']) }).strict()
    ),
    routesWithoutFields: z.array(z.string()),
    scope: z.literal('DECLARED_FIELD_NAMES_ONLY'),
  })
  .strict();
export type ResponseReview = z.infer<typeof ResponseReviewSchema>;

/** Phrases are matched as whole words ("cpf" in "customerCpf"), never inside another word. */
const KIND_PHRASES: ReadonlyArray<readonly [SensitiveKind, readonly string[]]> = [
  ['password', ['password', 'passwd', 'pwd', 'senha', 'passphrase']],
  ['card_security_code', ['cvv', 'cvc', 'cvv 2', 'cvc 2', 'security code', 'codigo seguranca', 'codigo de seguranca']],
  ['secret', [
    'secret', 'api key', 'chave api', 'chave de api', 'secret key', 'private key', 'chave privada', 'chave secreta', 'access key',
    'mnemonic', 'seed phrase', 'recovery phrase', 'recovery codes', 'backup codes', 'connection string', 'database url',
    'credentials', 'credenciais', 'encryption key', 'signing key',
    'encrypted seed', 'wallet seed', 'token hash', 'otp hash', 'pin hash', 'pfx', 'keystore',
  ]],
  ['session_token', [
    'access token', 'refresh token', 'id token', 'session token', 'auth token', 'bearer token', 'jwt', 'reset token',
    'api token', 'session id', 'verification token', 'invite token', 'token acesso', 'token de acesso',
  ]],
  ['card_number', ['card number', 'numero cartao', 'numero do cartao', 'cartao numero', 'credit card number', 'pan']],
  ['cpf', ['cpf']],
  ['identity_document', [
    'rg', 'cnh', 'ssn', 'passport', 'passaporte', 'passport number', 'national id', 'tax id', 'pis', 'nis', 'titulo eleitor',
    'titulo de eleitor', 'document number', 'numero documento', 'numero do documento', 'documento numero', 'identity number',
  ]],
  ['bank_account', [
    'account number', 'numero conta', 'numero da conta', 'conta numero', 'bank account', 'conta bancaria', 'iban', 'chave pix', 'pix key',
  ]],
  ['health', [
    'diagnostico', 'diagnosis', 'prontuario', 'medical record', 'medical history', 'historico medico', 'anamnese', 'alergias',
    'allergies', 'tipo sanguineo', 'blood type', 'laudo', 'medicamentos', 'medications',
  ]],
  ['special_category', [
    'religiao', 'religion', 'raca', 'race', 'etnia', 'ethnicity', 'orientacao sexual', 'sexual orientation', 'biometria',
    'biometrics', 'political opinion', 'opiniao politica', 'filiacao sindical',
  ]],
  ['birth_date', ['birth', 'birth date', 'date of birth', 'dob', 'birthday', 'birthdate', 'data nascimento', 'data de nascimento', 'nascimento']],
  ['income', ['salario', 'salary', 'renda', 'income']],
  ['email', ['email', 'e mail']],
  ['phone', ['phone', 'telefone', 'celular', 'mobile number', 'whatsapp', 'phone number']],
  ['address', ['endereco', 'address', 'logradouro', 'street address', 'cep', 'zip code', 'zipcode', 'postal code']],
];

/** The name alone does not tell: ask for a check instead of staying silent. */
const UNCLEAR_PHRASES = ['documento', 'document', 'doc', 'token', 'pin', 'otp', 'card', 'cartao', 'raw', 'payload', 'metadata', 'seed', 'salt'];
/** "panelToken" may open something; these never do. */
const HARMLESS_TOKEN = new Set(['page', 'next', 'previous', 'prev', 'cursor', 'continuation', 'sync', 'csrf', 'xsrf', 'per']);
/** Whole objects: the fields inside decide, and they were not declared. */
const UNDECLARED_OBJECTS = new Set([
  'user', 'users', 'usuario', 'usuarios', 'customer', 'customers', 'cliente', 'clientes', 'profile', 'perfil', 'person', 'pessoa',
  'patient', 'paciente', 'pacientes', 'owner', 'titular', 'employee', 'funcionario', 'member', 'account',
]);
/** An object with one of these names is reported once, whatever it has inside. */
const CONTAINER_KINDS: ReadonlyMap<string, SensitiveKind> = new Map([
  ['endereco', 'address'], ['enderecos', 'address'], ['address', 'address'], ['addresses', 'address'],
  ['prontuario', 'health'], ['anamnese', 'health'], ['credentials', 'secret'], ['credenciais', 'secret'], ['secrets', 'secret'],
]);

/** "hasPassword", "cpfVerified", "passwordUpdatedAt": facts about the field, not its content. */
const ABOUT_FIRST = new Set(['has', 'is', 'tem', 'possui', 'needs', 'must', 'requires', 'should', 'can', 'show']);
const ABOUT_LAST = new Set([
  'at', 'em', 'required', 'obrigatorio', 'obrigatoria', 'verified', 'verificado', 'verificada', 'validated', 'validado', 'valid', 'expired',
  'expires', 'policy', 'enabled', 'count', 'type', 'tipo', 'status', 'changed', 'updated', 'length', 'provider', 'confirmed', 'confirmado',
]);
const REFERENCE_LAST = new Set(['id', 'name', 'nome', 'label', 'prefix']);
const MASKED_PHRASES = [
  'masked', 'mascarado', 'mascarada', 'redacted', 'last 4', 'last four', 'last digits', 'ultimos 4', 'ultimos digitos', 'cartao final', 'card final',
];
const NON_POSTAL = new Set([
  'ip', 'mac', 'wallet', 'carteira', 'token', 'contract', 'contrato', 'mint', 'program', 'eth', 'evm', 'sol', 'solana', 'bitcoin', 'btc', 'server',
]);
const BUSINESS = new Set([
  'loja', 'lojas', 'store', 'stores', 'empresa', 'company', 'suporte', 'support', 'merchant', 'merchants', 'lojista', 'lojistas', 'partner', 'parceiro',
]);
const SIGN_IN_ROUTE = new Set([
  'login', 'signin', 'auth', 'oauth', 'token', 'session', 'sessions', 'sessao', 'entrar', 'refresh', 'signup', 'register', 'cadastro', 'mfa', 'otp',
]);
const KEY_ISSUING_ROUTE = new Set(['key', 'keys', 'apikey', 'apikeys', 'chave', 'chaves', 'secret', 'secrets', 'token', 'tokens', 'credentials']);

const CREDENTIALS = new Set<SensitiveKind>(['password', 'secret', 'session_token', 'card_security_code']);
const CONTACT = new Set<SensitiveKind>(['email', 'phone', 'address']);

const LABEL: Record<SensitiveKind, string> = {
  password: 'a password or its hash', secret: 'a secret or key', session_token: 'an access token', card_security_code: 'a card security code',
  card_number: 'a full card number', cpf: 'a CPF', identity_document: 'an identity document', bank_account: 'bank account or Pix key data',
  health: 'health data', special_category: 'specially protected personal data', birth_date: 'a birth date', income: 'income data',
  email: 'an email address', phone: 'a phone number', address: 'a postal address',
};

function wordsOf(segment: string): string[] {
  return segment
    .normalize('NFD')
    .replace(/\p{M}/gu, '')
    .replace(/([\p{Ll}\p{N}])(\p{Lu})/gu, '$1 $2')
    .replace(/(\p{Lu})(\p{Lu}\p{Ll})/gu, '$1 $2')
    .replace(/(\p{L})(\p{N})/gu, '$1 $2')
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter(Boolean);
}

/** Whole words in sequence, or the same phrase written without a separator ("apikey"). */
function hasPhrase(words: readonly string[], phrase: string): boolean {
  return ` ${words.join(' ')} `.includes(` ${phrase} `) || words.join('') === phrase.replaceAll(' ', '');
}

interface FieldReading {
  /** The part of the field that is reported; an object such as "cliente.endereco" is reported once. */
  field: string;
  kind: SensitiveKind | 'unclear' | null;
  masked: boolean;
  business: boolean;
}

function readField(name: string): FieldReading {
  const segments = name.split('.');
  const words = segments.map(wordsOf);
  const business = words.slice(0, -1).some((parent) => parent.some((word) => BUSINESS.has(word)));
  for (let i = 0; i < segments.length - 1; i += 1) {
    const kind = CONTAINER_KINDS.get((words[i] ?? []).join(' '));
    if (kind) return { field: segments.slice(0, i + 1).join('.'), kind, masked: false, business };
  }
  let leaf = words[words.length - 1] ?? [];
  // "cartao.numero", "senha.hash": the parent says what the number is.
  if (leaf.length === 1 && ['numero', 'number', 'value', 'valor', 'hash', 'salt'].includes(leaf[0] ?? '')) {
    leaf = [...(words[words.length - 2] ?? []), ...leaf];
  }
  const none: FieldReading = { field: name, kind: null, masked: false, business };
  if (ABOUT_FIRST.has(leaf[0] ?? '') || (leaf.length > 1 && ABOUT_LAST.has(leaf[leaf.length - 1] ?? ''))) return none;
  const masked = MASKED_PHRASES.some((phrase) => hasPhrase(leaf, phrase));
  for (const [kind, phrases] of KIND_PHRASES) {
    const matched = phrases.filter((phrase) => hasPhrase(leaf, phrase));
    if (matched.length === 0) continue;
    // "apiKeyId" and "secretName" point to the value; "taxId" and "sessionId" are the value.
    const last = leaf[leaf.length - 1] ?? '';
    if (REFERENCE_LAST.has(last) && !matched.some((phrase) => phrase.endsWith(` ${last}`))) return none;
    if (kind === 'address' && leaf.some((word) => NON_POSTAL.has(word))) return none;
    return { field: name, kind, masked, business };
  }
  // Only the exact name: "tokenSymbol", "nextPageToken" and "cardTitle" say what they are.
  const someToken = leaf.length > 1 && leaf[leaf.length - 1] === 'token' && !HARMLESS_TOKEN.has(leaf[leaf.length - 2] ?? '');
  if (someToken || UNCLEAR_PHRASES.includes(leaf.join(' '))) return { field: name, kind: 'unclear', masked, business };
  return none;
}

function pathWords(path: string): string[] {
  return path.split('/').filter((segment) => !segment.startsWith(':')).flatMap((segment) => {
    const words = wordsOf(segment);
    return [...words, words.join('')];
  });
}

function severityOfField(kind: SensitiveKind, route: ResponseRoute, business: boolean): ExposureSeverity {
  if (CREDENTIALS.has(kind)) {
    const words = pathWords(route.path);
    const signIn = kind === 'session_token' && words.some((word) => SIGN_IN_ROUTE.has(word));
    const issuesKey = (kind === 'secret' || kind === 'session_token') && route.methods.every((method) => method === 'POST') &&
      words.some((word) => KEY_ISSUING_ROUTE.has(word));
    return signIn || issuesKey ? 'ATTENTION' : 'CRITICAL';
  }
  if (CONTACT.has(kind) && business) return 'VERIFY';
  if (kind === 'card_number' || route.authenticated !== true) return 'HIGH';
  return 'ATTENTION';
}

function recommendationFor(kind: SensitiveKind, severity: ExposureSeverity): string {
  if (CREDENTIALS.has(kind)) {
    return severity === 'ATTENTION'
      ? 'Expected only when this route issues it: return it once, to its owner, with Cache-Control: no-store.'
      : 'Remove it from the response. If the route is already published, treat the value as exposed and replace it.';
  }
  if (severity === 'VERIFY') return 'Confirm that it belongs to a business and not to a person.';
  if (kind === 'card_number') return 'Return at most the last four digits.';
  if (severity === 'HIGH') return 'Remove it, or require login and return it only to its owner.';
  return 'Remove it if the screen does not use it; if it does, mask it and return it only to its owner.';
}

/** Example: reviewResponseFields([{ path: '/orders/:id', methods: ['GET'], responseFields: ['customer.cpf'] }]).status */
export function reviewResponseFields(routes: readonly ResponseRoute[]): ResponseReview {
  const findings: ResponseFinding[] = [];
  const notAlerted: ResponseReview['notAlerted'] = [];
  let fieldCount = 0;

  for (const route of routes) {
    const fields = route.responseFields.map((field) => (typeof field === 'string' ? { name: field } : field)) as
      Array<{ name: string; contains?: SensitiveKind | 'not_sensitive'; masked?: boolean }>;
    fieldCount += fields.length;
    // "items[].cpf" and "items.cpf" are the same field.
    const names = fields.map((field) => field.name.replaceAll('[]', ''));
    const access = route.authenticated === undefined ? 'NOT_DECLARED' : route.authenticated ? 'LOGIN_REQUIRED' : 'PUBLIC';
    const where = `${[...new Set(route.methods)].join('/')} ${route.path}`;
    const audience = access === 'LOGIN_REQUIRED' ? '' : access === 'PUBLIC' ? ', and anyone can call this route' : '; the route did not say whether it requires login';
    const seen = new Set<string>();

    fields.forEach((declared, index) => {
      const reading = readField(declared.name);
      const name = names[index] ?? declared.name;
      const declaredKind = declared.contains !== undefined && declared.contains !== 'not_sensitive' ? declared.contains : undefined;
      const undeclaredObject = declaredKind === undefined && reading.kind === null &&
        UNDECLARED_OBJECTS.has(wordsOf(name.split('.').pop() ?? '').join(' ')) && !names.some((other) => other.startsWith(`${name}.`));
      const kind = declaredKind ?? (undeclaredObject ? 'unclear' : reading.kind);
      if (kind === null) return;
      const field = declaredKind ? declared.name : reading.field;
      const key = `${kind} ${field}`;
      if (seen.has(key)) return;
      seen.add(key);

      const base = { path: route.path, field };
      if (declared.contains === 'not_sensitive') {
        notAlerted.push({ ...base, reason: 'DECLARED_NOT_SENSITIVE' });
        return;
      }
      // A masked password or security code is still one that should not be there.
      if ((declared.masked === true || reading.masked) && kind !== 'password' && kind !== 'card_security_code') {
        notAlerted.push({ ...base, reason: 'MASKED' });
        return;
      }
      const common = { ...base, methods: route.methods, access, basis: declaredKind ? 'DECLARED_BY_CALLER' : 'FIELD_NAME' } as const;
      if (kind === 'unclear') {
        findings.push({
          ...common, severity: 'VERIFY', kind,
          message: undeclaredObject
            ? `${where} returns the object "${field}" without saying which fields it has.`
            : `${where} returns "${field}", and the name does not say what it holds.`,
          recommendation: undeclaredObject
            ? 'List the fields inside it and review again.'
            : 'Check the code and send the field with "contains" (for example "cpf" or "not_sensitive").',
        });
        return;
      }
      const severity = severityOfField(kind, route, !declaredKind && reading.business);
      findings.push({
        ...common, severity, kind,
        message: `${where} returns ${LABEL[kind]} in "${field}"${audience}.`,
        recommendation: recommendationFor(kind, severity),
      });
    });
  }

  const counts = { CRITICAL: 0, HIGH: 0, ATTENTION: 0, VERIFY: 0 };
  for (const finding of findings) counts[finding.severity] += 1;
  findings.sort((a, b) => EXPOSURE_SEVERITIES.indexOf(a.severity) - EXPOSURE_SEVERITIES.indexOf(b.severity));
  const routesWithoutFields = routes.filter((route) => route.responseFields.length === 0).map((route) => route.path);
  const exposed = counts.CRITICAL + counts.HIGH + counts.ATTENTION > 0;
  return {
    status: exposed ? 'EXPOSURE_FOUND' : counts.VERIFY > 0 || routesWithoutFields.length > 0 ? 'REVIEW_NEEDED' : 'NO_KNOWN_PATTERN',
    routeCount: routes.length,
    fieldCount,
    counts,
    findings: findings.slice(0, RESPONSE_REVIEW_LIMITS.maxFindings),
    truncated: findings.length > RESPONSE_REVIEW_LIMITS.maxFindings,
    notAlerted: notAlerted.slice(0, RESPONSE_REVIEW_LIMITS.maxFindings),
    routesWithoutFields,
    scope: 'DECLARED_FIELD_NAMES_ONLY',
  };
}
