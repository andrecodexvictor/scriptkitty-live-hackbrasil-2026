/**
 * @file packages/security-actions/src/capabilities.ts
 * @description Registers the 18 Security Action Engine capabilities over ChainBreak,
 * JEV-as-a-Judge, CompanyBrainStore, and Hardened Kali LAB_SYNTHETIC Verification:
 * - Core 5: `security.chainbreak.analyze`, `security.chainbreak.get`,
 *   `security.judge.evaluate`, `security.remediation.spec`, `security.status`
 * - Audit & Evidence 3: `security.audit.start`, `security.audit.get`, `security.evidence.get`
 * - Anti-scan gate 2: `security.gate.plan`, `security.gate.verify` (LAB inventories, human approval)
 * - Tasks 2: `security.tasks.sync`, `security.tasks.list` (tenant-local only in LAB)
 * - Kali LAB_SYNTHETIC 6: `security.kali.lab_run`, `security.kali.service_inventory`,
 *   `security.kali.tls_review`, `security.kali.web_passive_baseline`,
 *   `security.kali.local_code_scan`, `security.kali.get_run`
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod/v3';
import { repositoryReview } from './repository-review.js';
import { incidentTools } from './incident-tools.js';
import {
  planScanGate,
  GateVerificationBusyError,
  verifyScanGate,
  verifyScanGateInWorker,
  type GateInventory,
  type GateSpec,
} from '../../runtime-guardian/dist/scan-gate/index.js';
import {
  createTaskIntegrations,
  severityOf,
  ticketFromPath,
  type IntegrationsOptions,
  type TaskRecord,
} from './tasks.js';
import type { PlanLedger } from './plans.js';
import {
  bindCustomerGraph,
  CUSTOMER_GRAPH_ID_PATTERN,
  CUSTOMER_GRAPH_LIMITS,
  CUSTOMER_GRAPH_PREFIX,
  CustomerGraphError,
  isCustomerFixtureId,
  type CustomerGraphStore,
} from './customer-graphs.js';
import { DeliveryError, type DeliveryService } from './deliveries.js';
import { CustomerGatePlanSchema, CustomerGateProfileSchema, summarizeGatePlan, summarizeGateProfiles } from './gate-summary.js';
import { RESPONSE_REVIEW_LIMITS, ResponseReviewSchema, ResponseRouteSchema, reviewResponseFields } from './response-fields.js';
import {
  analyzeFixture,
  analyzePolicyGraph,
  PolicyGraphInputSchema,
  ChainBreakError,
  isAllowedFixtureId,
  loadFixtureGraph,
  RemediationSpecSchema,
  resolveFixturePath,
  SecurityAnalysisSchema,
  verifyGraphIntegrity,
  verifyPolicyRemoval,
} from '../../chainbreak/dist/index.js';
import {
  buildAnalysisMerkleBundle,
  createEvidenceReceipt,
  verifyAnalysisMerkleBundle,
} from '../../evidence/dist/index.js';
import {
  type AtRestCipher,
  type DefenseMemory,
  CompanyBrainStore,
  CompanyContextError,
  TenantIsolationError,
} from '../../company-context/dist/index.js';
import {
  AdjudicationResultSchema,
  evaluateWithJevJudge,
  MockTypeSafeJevProvider,
  resolveJevProviderStatus,
  type JevEscalationPolicyConfig,
  type JevProvider,
  type TypeSafeClientLike,
} from '../../jev-judge/dist/index.js';
import {
  KALI_LAB_ACTION_IDS,
  KALI_LAB_SYNTHETIC_PROFILE,
  type KaliLabActionId,
  KaliSecurityError,
  KaliGetRunInputSchema,
  KaliLabRunInputSchema,
  KaliLocalCodeScanInputSchema,
  KaliServiceInventoryInputSchema,
  KaliTlsReviewInputSchema,
  KaliWebPassiveBaselineInputSchema,
} from '../../kali-mcp-assessment/dist/schemas.js';
import {
  executeKaliLabSyntheticAction,
  KaliLabRunStore,
  redactKaliLabValue,
} from '../../kali-mcp-assessment/dist/lab-runner.js';
import {
  ActionEngineError,
  createEngine,
  defineCapability,
  type AuditLogEntry,
  type CapabilityRunContext,
  type SecurityActionEngine,
} from './engine.js';

export const SECURITY_CAPABILITY_IDS = [
  'security.chainbreak.analyze',
  'security.chainbreak.get',
  'security.judge.evaluate',
  'security.remediation.spec',
  'security.status',
  'security.audit.start',
  'security.audit.get',
  'security.evidence.get',
  'security.gate.plan',
  'security.gate.verify',
  'security.tasks.sync',
  'security.tasks.list',
  'security.kali.lab_run',
  'security.kali.service_inventory',
  'security.kali.tls_review',
  'security.kali.web_passive_baseline',
  'security.kali.local_code_scan',
  'security.kali.get_run',
] as const;

export type SecurityCapabilityId = (typeof SECURITY_CAPABILITY_IDS)[number];

export interface ExternalAdapterStatus {
  status: string;
  mode: string;
  enabled: boolean;
  externalExecution: false;
  detail?: string;
}

export interface CreateSecurityActionEngineOptions {
  name?: string;
  version?: string;
  store?: CompanyBrainStore;
  defenseMemory?: DefenseMemory;
  repositoryRoot?: string;
  publicDemo?: boolean;
  dbPath?: string;
  /** Encrypts stored analyses before they reach the disk. Ignored when `store` is given. */
  cipher?: AtRestCipher;
  fixturesDir?: string;
  /** Directory with the anti-scan gate route inventories (defaults to fixtures/gate-lab). */
  gateInventoriesDir?: string;
  /** Optional configuration for status reporting only. LAB never contacts external services. */
  integrations?: IntegrationsOptions;
  /** Subscription plans per tenant. When set, remote access, monthly budget and integrations follow the plan. */
  plans?: PlanLedger;
  /**
   * Where customer-submitted graphs are kept. When set, `security.chainbreak.analyze_graph` is
   * registered; without it the engine only analyzes the allowlisted LAB fixtures.
   */
  customerGraphs?: CustomerGraphStore;
  /**
   * When true, `security.gate.plan_inventory` and `security.gate.verify_inventory` are registered:
   * the anti-scan gate is planned and checked against a route inventory submitted by the caller.
   * So is `security.routes.review_responses`, which reviews the response fields of those routes.
   */
  customerInventories?: boolean;
  /**
   * External deliveries (Linear, Slack) that wait for a person at the customer to approve them.
   * When set, `security.deliveries.propose` and `security.deliveries.list` are registered.
   */
  deliveries?: DeliveryService;
  workspaceRoot?: string;
  kaliRunStore?: KaliLabRunStore;
  jevProvider?: JevProvider;
  typesafeClient?: TypeSafeClientLike;
  escalationPolicy?: Partial<JevEscalationPolicyConfig>;
  externalAdaptersStatus?: () => Record<string, ExternalAdapterStatus>;
  defaultTimeoutMs?: number;
  defaultMaxCostUnits?: number;
  onAuditEvent?: (entry: AuditLogEntry) => void;
  now?: () => string;
}

function mapDomainError(
  err: unknown,
  ctx: CapabilityRunContext
): ActionEngineError {
  if (err instanceof ActionEngineError) {
    return err;
  }
  if (err instanceof TenantIsolationError) {
    return new ActionEngineError(
      'FORBIDDEN',
      err.message,
      {
        publicMessage: 'Cross-tenant resource access denied',
        correlationId: ctx.correlationId,
      }
    );
  }
  if (err instanceof CompanyContextError) {
    if (err.code === 'NOT_FOUND') {
      return new ActionEngineError('NOT_FOUND', err.message, {
        correlationId: ctx.correlationId,
      });
    }
    if (err.code === 'VALIDATION_ERROR') {
      return new ActionEngineError('INPUT_INVALID', err.message, {
        correlationId: ctx.correlationId,
      });
    }
    return new ActionEngineError('EXECUTION_FAILED', err.message, {
      correlationId: ctx.correlationId,
    });
  }
  if (err instanceof ChainBreakError) {
    if (err.code === 'DISALLOWED_FIXTURE' || err.code === 'COUNTERFACTUAL_UNSUPPORTED') {
      return new ActionEngineError('INPUT_INVALID', err.message, {
        correlationId: ctx.correlationId,
      });
    }
    if (err.code === 'FIXTURE_NOT_FOUND') {
      return new ActionEngineError('NOT_FOUND', err.message, {
        correlationId: ctx.correlationId,
      });
    }
  }
  if (err instanceof KaliSecurityError) {
    return mapKaliSecurityError(err, ctx.correlationId);
  }
  return new ActionEngineError(
    'EXECUTION_FAILED',
    err instanceof Error ? err.message : 'Security action execution failed',
    { correlationId: ctx.correlationId }
  );
}

function mapKaliSecurityError(err: KaliSecurityError, correlationId: string): ActionEngineError {
  if (
    err.code === 'KALI_TENANT_ISOLATION_VIOLATION' ||
    err.code.startsWith('E_SOD') ||
    err.code.startsWith('E_SCOPE') ||
    err.code === 'KALI_BLOCKED_IMDS_TARGET' ||
    err.code === 'KALI_BLOCKED_RFC1918_TARGET' ||
    err.code === 'KALI_BLOCKED_PUBLIC_OR_NONLAB_TARGET'
  ) {
    return new ActionEngineError('FORBIDDEN', err.message, { correlationId });
  }
  if (err.code === 'KALI_RUN_NOT_FOUND') {
    return new ActionEngineError('NOT_FOUND', err.message, { correlationId });
  }
  if (err.code === 'KALI_BUDGET_EXCEEDED') {
    return new ActionEngineError('BUDGET_EXCEEDED', err.message, { correlationId });
  }
  if (err.code === 'KALI_SANDBOX_UNAVAILABLE') {
    return new ActionEngineError('EXECUTION_FAILED', err.message, { correlationId });
  }
  return new ActionEngineError('INPUT_INVALID', err.message, { correlationId });
}

const AnalyzeInputSchema = z
  .object({
    fixtureId: z.string().trim().min(1, 'fixtureId is required'),
    policyVersion: z.string().trim().min(1).optional(),
  })
  .strict();

const AnalyzeOutputSchema = z.object({
  analysisId: z.string().min(1),
  status: z.string().min(1),
  idempotentReplay: z.boolean(),
  stored: z.literal(true),
  analysis: z.record(z.unknown()),
  evidence: z.array(z.record(z.unknown())),
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
});

const AnalyzeGraphInputSchema = z
  .object({
    graphId: z.string().regex(CUSTOMER_GRAPH_ID_PATTERN, 'graphId: 1 to 63 lowercase letters, digits, dots, underscores or hyphens'),
    graph: z.record(z.unknown()),
  })
  .strict();

const AnalyzeGraphOutputSchema = z.object({
  analysisId: z.string().min(1),
  graphId: z.string().min(1),
  status: z.string().min(1),
  idempotentReplay: z.boolean(),
  stored: z.literal(true),
  dataSource: z.literal('CUSTOMER_GRAPH'),
  inputSha256: z.string().regex(/^[a-f0-9]{64}$/),
  analysis: z.record(z.unknown()),
  evidence: z.array(z.record(z.unknown())),
  externalExecution: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
});

const GetAnalysisInputSchema = z
  .object({
    analysisId: z.string().trim().min(1, 'analysisId is required'),
  })
  .strict();

const GetAnalysisOutputSchema = z.object({
  analysis: z.record(z.unknown()),
  evidence: z.array(z.record(z.unknown())),
  adjudications: z.array(z.record(z.unknown())),
  remediationSpecs: z.array(z.record(z.unknown())),
  decisionHistory: z.array(z.record(z.unknown())),
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
});

const JudgeEvaluateInputSchema = z
  .object({
    analysisId: z.string().trim().min(1, 'analysisId is required'),
    expectedInputSha256: z
      .string()
      .regex(/^[a-f0-9]{64}$/i, 'expectedInputSha256 must be 64-char hex')
      .optional(),
    model: z.string().trim().min(1).optional(),
  })
  .strict();

const JudgeEvaluateOutputSchema = z.object({
  analysisId: z.string().min(1),
  adjudication: AdjudicationResultSchema,
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
});

const RemediationSpecInputSchema = z
  .object({
    analysisId: z.string().trim().min(1, 'analysisId is required'),
    pathId: z.string().trim().min(1, 'pathId is required'),
    verifyInMemory: z.boolean().optional(),
  })
  .strict();

const RemediationSpecOutputSchema = z.object({
  analysisId: z.string().min(1),
  pathId: z.string().min(1),
  remediationSpec: z.record(z.unknown()),
  verification: z.object({
    status: z.enum(['VERIFIED_IN_LAB', 'INCONCLUSIVE']),
    removedEdge: z.string(),
    beforeSha256: z.string(),
    afterSha256: z.string(),
    beforePaths: z.number().int().nonnegative(),
    remainingPaths: z.number().int().nonnegative(),
    operations: z.number().int().nonnegative(),
    preservedOperations: z.number().int().nonnegative(),
    evidenceMerkleRoot: z.string(),
    evidenceCount: z.number().int().positive(),
    releaseDecision: z.literal('PENDING_HUMAN_APPROVAL'),
  }).optional(),
  requiresHumanApproval: z.literal(true),
  autoApplyAllowed: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
});

/** Closed list: the gate only plans and verifies inventories shipped with the LAB. */
export const GATE_INVENTORY_IDS = ['lab-app', 'payments-portal'] as const;

const GatePlanInputSchema = z
  .object({
    inventoryId: z.enum(GATE_INVENTORY_IDS),
    targetMode: z.enum(['SUSPECT', 'ALL']).optional(),
  })
  .strict();

const GatePlanOutputSchema = z.object({
  inventoryId: z.enum(GATE_INVENTORY_IDS),
  synthetic: z.boolean(),
  spec: z.record(z.unknown()),
  specSha256: z.string().regex(/^[0-9a-f]{64}$/),
  mode: z.literal('LAB'),
  requiresHumanApproval: z.literal(true),
  autoApplyAllowed: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
});

const GateVerifyOutputSchema = z.object({
  inventoryId: z.enum(GATE_INVENTORY_IDS),
  synthetic: z.boolean(),
  status: z.enum(['VERIFIED_IN_LAB', 'INCONCLUSIVE']),
  specSha256: z.string().regex(/^[0-9a-f]{64}$/),
  merkleRoot: z.string().regex(/^[0-9a-f]{64}$/),
  leafCount: z.number().int().positive(),
  profiles: z.array(z.record(z.unknown())),
  checks: z.array(z.object({ id: z.string(), description: z.string(), passed: z.boolean() })),
  gateStats: z.record(z.unknown()),
  releaseDecision: z.literal('PENDING_HUMAN_APPROVAL'),
  mode: z.literal('LAB'),
  requiresHumanApproval: z.literal(true),
  autoApplyAllowed: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
  externalExecution: z.literal(false),
});

/**
 * Limits for a route inventory submitted by a customer. The gate plan and its synthetic
 * verification are computed in memory from it; nothing is stored and no customer system is called.
 */
export const CUSTOMER_INVENTORY_LIMITS = Object.freeze({ maxRoutes: 400, maxPathLength: 200 });
const CUSTOMER_INVENTORY_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,62}$/;

const GateInventoryRouteSchema = z
  .object({
    path: z.string().min(1).max(CUSTOMER_INVENTORY_LIMITS.maxPathLength).regex(/^\/(?!\/)[A-Za-z0-9._~\-/:]*$/),
    methods: z.array(z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'])).min(1).max(7),
    kind: z.enum(['page', 'api', 'machine', 'health']),
    authenticated: z.boolean().optional(),
  })
  .strict();

// Routes are validated inside the capability, so a refusal names the field and never the value.
const GateInventoryInputSchema = z
  .object({
    inventoryId: z.string().regex(CUSTOMER_INVENTORY_ID_PATTERN, 'inventoryId: 1 to 63 lowercase letters, digits, dots, underscores or hyphens'),
    routes: z.array(z.unknown()),
    targetMode: z.enum(['SUSPECT', 'ALL']).optional(),
  })
  .strict();

const customerGateLocks = {
  dataSource: z.literal('CUSTOMER_INVENTORY'),
  stored: z.literal(false),
  mode: z.literal('LAB'),
  requiresHumanApproval: z.literal(true),
  autoApplyAllowed: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
  externalExecution: z.literal(false),
};

const GateInventoryPlanOutputSchema = z.object({
  inventoryId: z.string().min(1),
  routeCount: z.number().int().positive(),
  spec: CustomerGatePlanSchema,
  specSha256: z.string().regex(/^[0-9a-f]{64}$/),
  ...customerGateLocks,
}).strict();

const GateInventoryVerifyOutputSchema = z.object({
  inventoryId: z.string().min(1),
  routeCount: z.number().int().positive(),
  status: z.enum(['VERIFIED_IN_LAB', 'INCONCLUSIVE']),
  specSha256: z.string().regex(/^[0-9a-f]{64}$/),
  merkleRoot: z.string().regex(/^[0-9a-f]{64}$/),
  leafCount: z.number().int().positive(),
  profiles: z.array(CustomerGateProfileSchema),
  checks: z.array(z.object({ id: z.string(), description: z.string(), passed: z.boolean() })),
  releaseDecision: z.literal('PENDING_HUMAN_APPROVAL'),
  ...customerGateLocks,
}).strict();

// As in the gate inventory, routes are validated inside the capability so a refusal never echoes a value.
const ResponseReviewInputSchema = z
  .object({
    inventoryId: z.string().regex(CUSTOMER_INVENTORY_ID_PATTERN, 'inventoryId: 1 to 63 lowercase letters, digits, dots, underscores or hyphens'),
    routes: z.array(z.unknown()),
  })
  .strict();

const ResponseReviewOutputSchema = z.object({
  inventoryId: z.string().min(1),
  ...ResponseReviewSchema.shape,
  ...customerGateLocks,
}).strict();

const TasksSyncInputSchema = z
  .object({ analysisId: z.string().trim().min(1, 'analysisId is required') })
  .strict();

const IntegrationStateSchema = z.enum(['BLOCKED_IN_LAB', 'NOT_CONFIGURED']);
const NotifyOutcomeSchema = z.object({ state: IntegrationStateSchema.or(z.literal('PLAN_NOT_INCLUDED')) });
const TaskRecordSchema = z.object({
  fingerprint: z.string(),
  severity: z.enum(['P0', 'P1', 'P2', 'P3']),
  title: z.string(),
  analysisId: z.string(),
  pathId: z.string(),
  status: z.enum(['OPEN', 'FIX_VERIFIED_PENDING_REVIEW']),
  linear: z.object({ identifier: z.string(), url: z.string() }).nullable(),
  updatedAt: z.string(),
});

const TasksSyncOutputSchema = z.object({
  analysisId: z.string(),
  tasks: z.array(TaskRecordSchema.extend({ linearResult: NotifyOutcomeSchema, slackResult: NotifyOutcomeSchema, emailResult: NotifyOutcomeSchema })),
  integrations: z.object({ linear: IntegrationStateSchema, slack: IntegrationStateSchema, email: IntegrationStateSchema }),
  closesIssues: z.literal(false),
  mode: z.literal('LAB'),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
});

const DeliveryTargetSchema = z.enum(['linear', 'slack']);
const DeliveriesProposeInputSchema = z
  .object({
    analysisId: z.string().trim().min(1, 'analysisId is required'),
    pathId: z.string().trim().min(1, 'pathId is required'),
    targets: z.array(DeliveryTargetSchema).min(1).max(2).optional(),
  })
  .strict();
const DeliveryViewSchema = z.object({
  deliveryId: z.string(),
  status: z.enum(['PENDING_HUMAN_APPROVAL', 'SENDING', 'REJECTED', 'EXPIRED', 'SENT', 'FAILED']),
  targets: z.array(DeliveryTargetSchema),
  severity: z.string(),
  title: z.string(),
  analysisId: z.string(),
  pathId: z.string(),
  requestedBy: z.string(),
  createdAt: z.string(),
  expiresAt: z.string(),
  decidedAt: z.string().nullable(),
  results: z.record(z.object({ state: z.string(), reference: z.string().optional(), url: z.string().optional(), error: z.string().optional() })),
});
const DeliveryLocksSchema = {
  requiresHumanApproval: z.literal(true),
  approvalChannel: z.literal('EMAIL_TO_REGISTERED_APPROVER'),
  closesIssues: z.literal(false),
  autoApplyAllowed: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
};
const DeliveriesProposeOutputSchema = z.object({ delivery: DeliveryViewSchema, alreadyPending: z.boolean(), ...DeliveryLocksSchema });
const DeliveriesListOutputSchema = z.object({ deliveries: z.array(DeliveryViewSchema), ...DeliveryLocksSchema });

const TasksListOutputSchema = z.object({
  tasks: z.array(TaskRecordSchema.extend({ linearState: z.string().nullable() })),
  pending: z.number().int().nonnegative(),
  integrations: z.object({ linear: IntegrationStateSchema, slack: IntegrationStateSchema, email: IntegrationStateSchema }),
  mode: z.literal('LAB'),
});

function defaultGateInventoriesDir(): string {
  const candidate = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../fixtures/gate-lab');
  return fs.existsSync(candidate) ? candidate : path.resolve(process.cwd(), 'fixtures/gate-lab');
}

const StatusInputSchema = z.object({}).strict();

const StatusOutputSchema = z.object({
  service: z.string().min(1),
  version: z.string().min(1),
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
  HARNESS2_EXPERIMENTS_ENABLED: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
  jevProviderStatus: z.enum(['LIVE', 'NOT_CONFIGURED']),
  components: z.record(z.record(z.unknown())),
  adapters: z.record(z.unknown()),
  timestamp: z.string().datetime(),
});

const AuditStartInputSchema = z
  .object({
    fixtureId: z.string().trim().min(1).optional(),
    targetRef: z.string().trim().min(1).optional(),
    policyVersion: z.string().trim().min(1).optional(),
    includeJudge: z.boolean().optional(),
  })
  .strict();

const AuditStartOutputSchema = z.object({
  auditId: z.string().min(1),
  runId: z.string().min(1),
  analysisId: z.string().min(1),
  tenantId: z.string().min(1),
  fixtureId: z.string().min(1),
  status: z.string().min(1),
  idempotentReplay: z.boolean(),
  stored: z.literal(true),
  redacted: z.literal(true),
  findingCount: z.number().int().nonnegative(),
  evidenceIds: z.array(z.string()),
  analysis: z.record(z.unknown()),
  evidence: z.array(z.record(z.unknown())),
  adjudication: z.record(z.unknown()).nullable(),
  remediationSpecs: z.array(z.record(z.unknown())),
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
  externalExecution: z.literal(false),
});

const AuditGetInputSchema = z
  .object({
    auditId: z.string().trim().min(1).optional(),
    analysisId: z.string().trim().min(1).optional(),
  })
  .strict()
  .superRefine((data, zCtx) => {
    if (!data.auditId && !data.analysisId) {
      zCtx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['auditId'],
        message: 'Either auditId or analysisId is required',
      });
    }
  });

const AuditGetOutputSchema = z.object({
  auditId: z.string().min(1),
  analysisId: z.string().min(1),
  tenantId: z.string().min(1),
  status: z.string().min(1),
  redacted: z.literal(true),
  analysis: z.record(z.unknown()),
  evidence: z.array(z.record(z.unknown())),
  adjudications: z.array(z.record(z.unknown())),
  remediationSpecs: z.array(z.record(z.unknown())),
  decisionHistory: z.array(z.record(z.unknown())),
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
  externalExecution: z.literal(false),
});

const EvidenceGetInputSchema = z
  .object({
    evidenceId: z.string().trim().min(1).optional(),
    analysisId: z.string().trim().min(1).optional(),
  })
  .strict()
  .superRefine((data, zCtx) => {
    if (!data.evidenceId && !data.analysisId) {
      zCtx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['evidenceId'],
        message: 'Either evidenceId or analysisId is required',
      });
    }
  });

const EvidenceGetOutputSchema = z.object({
  tenantId: z.string().min(1),
  analysisId: z.string().min(1).nullable(),
  evidenceId: z.string().min(1).nullable(),
  redacted: z.literal(true),
  verified: z.boolean(),
  evidence: z.array(z.record(z.unknown())),
  mode: z.literal('LAB'),
  productionTested: z.literal(false),
  mergeAllowed: z.literal(false),
  deployAllowed: z.literal(false),
  externalExecution: z.literal(false),
});

export interface SecurityActionRuntime {
  engine: SecurityActionEngine;
  store: CompanyBrainStore;
  kaliRunStore: KaliLabRunStore;
  close: () => void;
}

/**
 * Creates the canonical SecurityActionEngine wired to ChainBreak, JEV-as-a-Judge,
 * and a tenant-isolated CompanyBrainStore. Both direct callers and MCP Streamable HTTP
 * invoke this exact engine instance via `engine.invoke(...)`.
 */
export function createSecurityActionRuntime(
  options: CreateSecurityActionEngineOptions = {}
): SecurityActionRuntime {
  if (options.publicDemo && (options.defenseMemory || options.repositoryRoot)) {
    throw new Error('Private tools cannot be registered in the public demo');
  }
  const repository = options.repositoryRoot && options.defenseMemory
    ? [repositoryReview(options.repositoryRoot, options.defenseMemory.policy.tenantId)]
    : [];
  const ownsStore = options.store === undefined;
  const store =
    options.store ??
    new CompanyBrainStore({
      dbPath: options.dbPath ?? ':memory:',
      now: options.now,
      cipher: options.cipher,
    });
  const nowFn = options.now ?? (() => new Date().toISOString());
  const engineName = options.name ?? '@script-kitty/security-actions';
  const engineVersion = options.version ?? '0.1.0';
  const tasks = createTaskIntegrations(options.integrations);

  const analyzeCapability = defineCapability({
    id: 'security.chainbreak.analyze',
    title: 'ChainBreak Policy Graph Analyze',
    description:
      'Runs deterministic ChainBreak LAB reachability analysis on an allowlisted fixture and persists tenant-isolated evidence in CompanyBrainStore.',
    inputSchema: AnalyzeInputSchema,
    outputSchema: AnalyzeOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 10,
      timeoutMs: 10_000,
    },
    annotations: {
      readOnly: false,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        if (!isAllowedFixtureId(input.fixtureId)) {
          throw new ActionEngineError(
            'INPUT_INVALID',
            `Fixture '${input.fixtureId}' is not in the authorized ChainBreak LAB allowlist`,
            { correlationId: ctx.correlationId }
          );
        }

        const { canonicalId } = resolveFixturePath(
          input.fixtureId,
          options.fixturesDir
        );
        const rawGraph = loadFixtureGraph(input.fixtureId, options.fixturesDir);
        const integrity = verifyGraphIntegrity(rawGraph);
        const fixturePolicyVersion =
          typeof rawGraph.policyVersion === 'string' &&
          rawGraph.policyVersion.trim().length > 0
            ? rawGraph.policyVersion.trim()
            : 'unknown';

        if (
          input.policyVersion &&
          input.policyVersion !== fixturePolicyVersion
        ) {
          throw new ActionEngineError(
            'INPUT_INVALID',
            `Requested policyVersion '${input.policyVersion}' does not match fixture policyVersion '${fixturePolicyVersion}'`,
            { correlationId: ctx.correlationId }
          );
        }

        const effectivePolicyVersion =
          input.policyVersion ?? fixturePolicyVersion;

        if (integrity.valid) {
          const existing = store.findAnalysisByIdempotency(ctx.tenantId, {
            fixtureId: canonicalId,
            policyVersion: effectivePolicyVersion,
            inputSha256: integrity.computedInputSha256,
          });
          if (existing) {
            return {
              analysisId: existing.analysisId,
              status: existing.status,
              idempotentReplay: true,
              stored: true as const,
              analysis: existing as unknown as Record<string, unknown>,
              evidence: existing.evidence as unknown as Array<
                Record<string, unknown>
              >,
              mode: 'LAB' as const,
              productionTested: false as const,
              mergeAllowed: false as const,
              deployAllowed: false as const,
            };
          }
        }

        const analysis = analyzeFixture(input.fixtureId, {
          fixturesDir: options.fixturesDir,
          policyVersion: input.policyVersion,
          executionScope: {
            tenantId: ctx.tenantId,
            principalId: ctx.principal.principalId,
            mode: 'LAB',
            allowedFixtures: [canonicalId, input.fixtureId],
            allowedPolicyVersions: [effectivePolicyVersion],
            maxNodes: 500,
            maxDepth: 12,
            maxPaths: 50,
            maxDurationMs: Math.min(5_000, ctx.budgetRemainingMs),
            allowProductionExecution: false,
            allowAutoMergeOrDeploy: false,
          },
          bindToAuthenticatedTenant: true,
          now: nowFn(),
        });

        const persisted = store.saveAnalysis(ctx.tenantId, analysis, {
          actorPrincipalId: ctx.principal.principalId,
          correlationId: ctx.correlationId,
          sourceRef: analysis.fixtureId,
        });

        return {
          analysisId: persisted.analysisId,
          status: persisted.status,
          idempotentReplay: false,
          stored: true as const,
          analysis: persisted as unknown as Record<string, unknown>,
          evidence: persisted.evidence as unknown as Array<
            Record<string, unknown>
          >,
          mode: 'LAB' as const,
          productionTested: false as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const customerGraphs = options.customerGraphs;
  // The security:judge permission is the customer's consent to send a scrubbed summary to the
  // external advisory provider. A caller without it never triggers an external request.
  const judgeProviderFor = (ctx: CapabilityRunContext): JevProvider | undefined =>
    options.jevProvider?.mode === 'LIVE' && !ctx.principal.scopes.some((scope) => ['security:judge', 'security:*', '*'].includes(scope))
      ? new MockTypeSafeJevProvider()
      : options.jevProvider;
  const analyzeGraphCapability = defineCapability({
    id: 'security.chainbreak.analyze_graph',
    title: 'ChainBreak Customer Graph Analyze',
    description:
      'Runs deterministic ChainBreak reachability analysis on an access graph submitted by the caller. The graph is bound to the authenticated tenant, hashed, stored and analyzed in memory; nothing is executed against customer systems.',
    inputSchema: AnalyzeGraphInputSchema,
    outputSchema: AnalyzeGraphOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 10,
      timeoutMs: 10_000,
    },
    annotations: {
      readOnly: false,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        if (!customerGraphs) {
          throw new ActionEngineError('EXECUTION_FAILED', 'Customer graph analysis is not configured', {
            correlationId: ctx.correlationId,
          });
        }
        const graph = bindCustomerGraph(input.graph, input.graphId, ctx.tenantId);
        const parsed = PolicyGraphInputSchema.safeParse(graph);
        if (!parsed.success) {
          // Field path and error kind only: zod messages can repeat the received value, and
          // values from the customer graph are never echoed.
          const issues = parsed.error.errors.slice(0, 8)
            .map((issue) => `${issue.path.join('.') || 'graph'}: ${issue.code}`);
          throw new ActionEngineError('INPUT_INVALID', `Graph does not match chainbreak.graph.v1 (${issues.join('; ')})`, {
            correlationId: ctx.correlationId,
          });
        }
        const fixtureId = CUSTOMER_GRAPH_PREFIX + input.graphId;
        const plan = options.plans?.planFor(ctx.tenantId);
        if (plan && plan.services !== null && !customerGraphs.hasGraph(ctx.tenantId, input.graphId) &&
            customerGraphs.countGraphs(ctx.tenantId) >= plan.services) {
          throw new ActionEngineError(
            'FORBIDDEN',
            `Plan ${plan.name} covers ${plan.services} service(s); remove one or change plans to analyze '${input.graphId}'`,
            { correlationId: ctx.correlationId }
          );
        }
        const now = nowFn();
        if (plan) {
          customerGraphs.purgeBefore(ctx.tenantId, new Date(Date.parse(now) - plan.historyDays * 86_400_000).toISOString());
        }
        const inputSha256 = verifyGraphIntegrity(graph).computedInputSha256;
        const policyVersion = parsed.data.policyVersion;
        const reply = (stored: { analysisId: string; status: string; evidence: unknown }, idempotentReplay: boolean) => ({
          analysisId: stored.analysisId,
          graphId: input.graphId,
          status: stored.status,
          idempotentReplay,
          stored: true as const,
          dataSource: 'CUSTOMER_GRAPH' as const,
          inputSha256,
          analysis: stored as unknown as Record<string, unknown>,
          evidence: stored.evidence as Array<Record<string, unknown>>,
          externalExecution: false as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
        });

        // Stored first: a later correction check needs the exact graph behind the analysis.
        customerGraphs.put(ctx.tenantId, input.graphId, inputSha256, graph, now);
        const existing = store.findAnalysisByIdempotency(ctx.tenantId, { fixtureId, policyVersion, inputSha256 });
        if (existing) return reply(existing, true);

        const analysis = analyzePolicyGraph(graph, {
          executionScope: {
            tenantId: ctx.tenantId,
            principalId: ctx.principal.principalId,
            mode: 'LAB',
            allowedFixtures: [fixtureId],
            allowedPolicyVersions: [policyVersion],
            maxNodes: CUSTOMER_GRAPH_LIMITS.maxNodes,
            maxDepth: 12,
            maxPaths: 50,
            maxDurationMs: Math.max(1, Math.min(5_000, ctx.budgetRemainingMs)),
            allowProductionExecution: false,
            allowAutoMergeOrDeploy: false,
          },
          now,
        });
        const persisted = store.saveAnalysis(ctx.tenantId, analysis, {
          actorPrincipalId: ctx.principal.principalId,
          correlationId: ctx.correlationId,
          sourceRef: fixtureId,
        });
        return reply(persisted, false);
      } catch (err) {
        if (err instanceof CustomerGraphError) {
          throw new ActionEngineError('INPUT_INVALID', err.message, { correlationId: ctx.correlationId });
        }
        throw mapDomainError(err, ctx);
      }
    },
  });

  const getCapability = defineCapability({
    id: 'security.chainbreak.get',
    title: 'ChainBreak Analysis Get',
    description:
      'Retrieves persisted SecurityAnalysis, ChainBreakEvidence, AdjudicationResult, RemediationSpec, and DecisionHistory scoped strictly to the caller tenantId.',
    inputSchema: GetAnalysisInputSchema,
    outputSchema: GetAnalysisOutputSchema,
    access: {
      requiredScopes: ['security:read'],
      costUnits: 1,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const context = store.getAnalysisWithContext(
          ctx.tenantId,
          input.analysisId
        );
        if (!context) {
          throw new ActionEngineError(
            'NOT_FOUND',
            `Analysis '${input.analysisId}' not found`,
            { correlationId: ctx.correlationId }
          );
        }
        return {
          analysis: context.analysis as unknown as Record<string, unknown>,
          evidence: context.evidence as unknown as Array<
            Record<string, unknown>
          >,
          adjudications: context.adjudications as unknown as Array<
            Record<string, unknown>
          >,
          remediationSpecs: context.remediationSpecs as unknown as Array<
            Record<string, unknown>
          >,
          decisionHistory: context.decisionHistory as unknown as Array<
            Record<string, unknown>
          >,
          mode: 'LAB' as const,
          productionTested: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const judgeEvaluateCapability = defineCapability({
    id: 'security.judge.evaluate',
    title: 'JEV-as-a-Judge Advisory Evaluate',
    description:
      'Evaluates a persisted LAB analysis via deterministic pre-validations, sanitized TypeSafe JEV inference (or explicit offline mock), escalation policy, and deterministic risk checks.',
    inputSchema: options.publicDemo ? JudgeEvaluateInputSchema.omit({ model: true }) : JudgeEvaluateInputSchema,
    outputSchema: JudgeEvaluateOutputSchema,
    access: {
      requiredScopes: ['security:judge'],
      costUnits: 15,
      timeoutMs: 15_000,
    },
    annotations: {
      readOnly: false,
      destructive: false,
      idempotent: false,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const ctxData = store.getAnalysisWithContext(
          ctx.tenantId,
          input.analysisId
        );
        if (!ctxData) {
          throw new ActionEngineError(
            'NOT_FOUND',
            `Analysis '${input.analysisId}' not found`,
            { correlationId: ctx.correlationId }
          );
        }

        const adjudication = await evaluateWithJevJudge({
          analysis: ctxData.analysis as any,
          evidence: ctxData.evidence as any,
          authContext: {
            principalId: ctx.principal.principalId,
            tenantId: ctx.tenantId,
            correlationId: ctx.correlationId,
          },
          expectedInputSha256: input.expectedInputSha256,
          escalationPolicy: options.escalationPolicy,
          provider: options.jevProvider,
          client: options.typesafeClient,
          model: 'model' in input && typeof input.model === 'string' ? input.model : undefined,
          signal: ctx.signal,
          timeoutMs: ctx.budgetRemainingMs,
          now: nowFn(),
        });

        store.saveAdjudication(ctx.tenantId, adjudication, {
          actorPrincipalId: ctx.principal.principalId,
          correlationId: ctx.correlationId,
          sourceRef:
            adjudication.sourceRefs[0] ?? ctxData.analysis.fixtureId,
        });

        return {
          analysisId: input.analysisId,
          adjudication,
          mode: 'LAB' as const,
          productionTested: false as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const remediationSpecCapability = defineCapability({
    id: 'security.remediation.spec',
    title: 'Defensive Remediation Spec',
    description:
      'Returns the defensive policy change proposal. With verifyInMemory, reruns a single permission removal against the original LAB fixture and verifies its evidence. Requires human approval.',
    inputSchema: RemediationSpecInputSchema,
    outputSchema: RemediationSpecOutputSchema,
    access: {
      requiredScopes: ['security:remediate'],
      costUnits: 5,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const analysis = store.getAnalysisOrThrow(
          ctx.tenantId,
          input.analysisId
        );

        const pathExists = analysis.paths.some(
          (p) => (p as { pathId?: string }).pathId === input.pathId
        );
        if (!pathExists) {
          throw new ActionEngineError(
            'NOT_FOUND',
            `AttackPath '${input.pathId}' not found in analysis '${input.analysisId}'`,
            { correlationId: ctx.correlationId }
          );
        }

        // Reading a proposal must not backfill storage or update task state.
        const spec = store.getRemediationSpecForPath(ctx.tenantId, input.analysisId, input.pathId)
          ?? analysis.remediationSpecs.find((s) => s.pathId === input.pathId);
        if (!spec) {
          throw new ActionEngineError(
            'NOT_FOUND',
            `RemediationSpec for path '${input.pathId}' not available`,
            { correlationId: ctx.correlationId }
          );
        }

        let verification: z.infer<typeof RemediationSpecOutputSchema>['verification'];
        if (input.verifyInMemory) {
          const before = SecurityAnalysisSchema.parse(analysis);
          const proposal = RemediationSpecSchema.parse(spec);
          let graph: Record<string, unknown>;
          if (isCustomerFixtureId(before.fixtureId)) {
            const kept = customerGraphs?.get(ctx.tenantId, before.fixtureId.slice(CUSTOMER_GRAPH_PREFIX.length), before.inputSha256);
            if (!kept) {
              throw new ActionEngineError('NOT_FOUND', 'The graph behind this analysis is no longer stored; analyze it again to check a correction.', {
                correlationId: ctx.correlationId,
              });
            }
            graph = kept;
          } else {
            graph = loadFixtureGraph(before.fixtureId, options.fixturesDir);
          }
          const { after, removedEdge, verification: status } = verifyPolicyRemoval(graph, before, proposal);
          const receipts = before.evidence.map((evidence) => {
            if (!evidence.verified) {
              throw new ActionEngineError('INPUT_INVALID', 'Review requires verified evidence for the original analysis.');
            }
            return createEvidenceReceipt({ tenantId: ctx.tenantId, analysisId: before.analysisId, evidence });
          });
          const bundle = buildAnalysisMerkleBundle({ tenantId: ctx.tenantId, analysisId: before.analysisId, receipts });
          if (!verifyAnalysisMerkleBundle(bundle).valid || bundle.leafCount === 0) {
            throw new ActionEngineError('EXECUTION_FAILED', 'Review could not verify the original evidence bundle.');
          }
          verification = {
            status,
            removedEdge,
            beforeSha256: before.inputSha256,
            afterSha256: after.inputSha256,
            beforePaths: before.paths.length,
            remainingPaths: after.paths.length,
            operations: after.legitimateOperations.length,
            preservedOperations: after.legitimateOperations.filter(({ preserved }) => preserved).length,
            evidenceMerkleRoot: bundle.merkleRoot,
            evidenceCount: bundle.leafCount,
            releaseDecision: 'PENDING_HUMAN_APPROVAL',
          };
        }

        return {
          analysisId: input.analysisId,
          pathId: input.pathId,
          remediationSpec: spec as unknown as Record<string, unknown>,
          ...(verification ? { verification } : {}),
          requiresHumanApproval: true as const,
          autoApplyAllowed: false as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const statusCapability = defineCapability({
    id: 'security.status',
    title: 'Security Action Engine Status',
    description:
      'Reports component readiness, LAB-only boundary, JEV provider configuration status, and Harness2 feature flag status.',
    inputSchema: StatusInputSchema,
    outputSchema: StatusOutputSchema,
    access: {
      requiredScopes: ['security:status'],
      costUnits: 0,
      timeoutMs: 2_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(_input, ctx) {
      const jevStatus: 'LIVE' | 'NOT_CONFIGURED' =
        options.jevProvider?.mode === 'LIVE' || options.typesafeClient
          ? 'LIVE'
          : options.jevProvider?.mode === 'MOCK'
            ? 'NOT_CONFIGURED'
            : resolveJevProviderStatus();

      const externalAdapters = options.externalAdaptersStatus?.() ?? {
        patchcat: {
          status: 'ISOLATED_LAB_ONLY',
          mode: 'LAB',
          enabled: false,
          externalExecution: false,
        },
        typesafeJev: {
          status: jevStatus,
          mode: jevStatus === 'LIVE' ? 'LIVE' : 'MOCK_OFFLINE',
          enabled: jevStatus === 'LIVE',
          externalExecution: false,
        },
        factoryDeliveryGate: {
          status: 'READY',
          mode: 'LAB',
          enabled: true,
          externalExecution: false,
        },
      };

      return {
        service: engineName,
        version: engineVersion,
        mode: 'LAB' as const,
        productionTested: false as const,
        HARNESS2_EXPERIMENTS_ENABLED: false as const,
        mergeAllowed: false as const,
        deployAllowed: false as const,
        jevProviderStatus: jevStatus,
        components: {
          chainbreak: {
            status: 'READY',
            mode: 'LAB',
            allowlistFixtures: 4,
          },
          jevJudge: {
            status: jevStatus === 'LIVE' ? 'LIVE' : 'MOCK_FALLBACK_ONLY',
            providerStatus: jevStatus,
          },
          companyContext: {
            status: 'READY',
            tenantIsolated: true,
            storage: 'node:sqlite',
          },
          kaliLabSynthetic: {
            status: 'READY',
            profile: KALI_LAB_SYNTHETIC_PROFILE,
            mode: 'LAB_SANDBOX_ONLY',
            actions: [...KALI_LAB_ACTION_IDS],
            externalExecution: false,
          },
          plan: options.plans
            ? { enforced: true, ...options.plans.usage(ctx.tenantId) }
            : { enforced: false, mode: 'LAB' },
          taskIntegrations: {
            ...tasks.integrations,
            externalExecution: false,
            closesIssues: false,
          },
          scanGate: {
            status: 'READY',
            mode: 'LAB',
            inventories: [...GATE_INVENTORY_IDS],
            customerInventory: options.customerInventories === true,
            requiresHumanApproval: true,
          },
          actionEngine: {
            status: 'READY',
            capabilities: [...SECURITY_CAPABILITY_IDS],
          },
        },
        adapters: {
          externalExecution: false,
          ...externalAdapters,
        },
        timestamp: nowFn(),
      };
    },
  });

  const auditRunIndex = new Map<
    string,
    { auditId: string; analysisId: string; tenantId: string }
  >();
  const MAX_AUDIT_RUN_INDEX_ENTRIES = 2000;
  const setAuditRunIndex = (
    key: string,
    entry: { auditId: string; analysisId: string; tenantId: string }
  ): void => {
    if (!auditRunIndex.has(key)) {
      while (auditRunIndex.size >= MAX_AUDIT_RUN_INDEX_ENTRIES) {
        const oldestKey = auditRunIndex.keys().next().value;
        if (oldestKey === undefined) break;
        auditRunIndex.delete(oldestKey);
      }
    }
    auditRunIndex.delete(key);
    auditRunIndex.set(key, entry);
  };

  const auditStartCapability = defineCapability({
    id: 'security.audit.start',
    title: 'Continuous Security Audit Start (LAB)',
    description:
      'Runs deterministic ChainBreak LAB audit on an allowlisted fixture, persists tenant-isolated analysis/evidence/remediation/adjudication in CompanyBrainStore, and returns redacted audit results.',
    inputSchema: AuditStartInputSchema,
    outputSchema: AuditStartOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 15,
      timeoutMs: 15_000,
    },
    annotations: {
      readOnly: false,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const requestedFixture = (
          input.fixtureId ??
          input.targetRef ??
          'payments-lab/unsafe-rollout'
        ).trim();

        if (!isAllowedFixtureId(requestedFixture)) {
          throw new ActionEngineError(
            'INPUT_INVALID',
            `Fixture '${requestedFixture}' is not in the authorized ChainBreak LAB allowlist`,
            { correlationId: ctx.correlationId }
          );
        }

        const { canonicalId } = resolveFixturePath(
          requestedFixture,
          options.fixturesDir
        );
        const rawGraph = loadFixtureGraph(
          requestedFixture,
          options.fixturesDir
        );
        const integrity = verifyGraphIntegrity(rawGraph);
        const fixturePolicyVersion =
          typeof rawGraph.policyVersion === 'string' &&
          rawGraph.policyVersion.trim().length > 0
            ? rawGraph.policyVersion.trim()
            : 'unknown';

        if (
          input.policyVersion &&
          input.policyVersion !== fixturePolicyVersion
        ) {
          throw new ActionEngineError(
            'INPUT_INVALID',
            `Requested policyVersion '${input.policyVersion}' does not match fixture policyVersion '${fixturePolicyVersion}'`,
            { correlationId: ctx.correlationId }
          );
        }

        const effectivePolicyVersion =
          input.policyVersion ?? fixturePolicyVersion;

        let persisted = integrity.valid
          ? store.findAnalysisByIdempotency(ctx.tenantId, {
              fixtureId: canonicalId,
              policyVersion: effectivePolicyVersion,
              inputSha256: integrity.computedInputSha256,
            })
          : null;
        const idempotentReplay = persisted !== null;

        if (!persisted) {
          const analysis = analyzeFixture(requestedFixture, {
            fixturesDir: options.fixturesDir,
            policyVersion: input.policyVersion,
            executionScope: {
              tenantId: ctx.tenantId,
              principalId: ctx.principal.principalId,
              mode: 'LAB',
              allowedFixtures: [canonicalId, requestedFixture],
              allowedPolicyVersions: [effectivePolicyVersion],
              maxNodes: 500,
              maxDepth: 12,
              maxPaths: 50,
              maxDurationMs: Math.min(5_000, ctx.budgetRemainingMs),
              allowProductionExecution: false,
              allowAutoMergeOrDeploy: false,
            },
            bindToAuthenticatedTenant: true,
            now: nowFn(),
          });

          persisted = store.saveAnalysis(ctx.tenantId, analysis, {
            actorPrincipalId: ctx.principal.principalId,
            correlationId: ctx.correlationId,
            sourceRef: analysis.fixtureId,
          });
        }

        let adjudicationRecord: Record<string, unknown> | null = null;
        if (input.includeJudge !== false) {
          const adjudication = await evaluateWithJevJudge({
            analysis: persisted as any,
            evidence: persisted.evidence as any,
            authContext: {
              principalId: ctx.principal.principalId,
              tenantId: ctx.tenantId,
              correlationId: ctx.correlationId,
            },
            escalationPolicy: options.escalationPolicy,
            provider: judgeProviderFor(ctx),
            client: options.typesafeClient,
            signal: ctx.signal,
            timeoutMs: ctx.budgetRemainingMs,
            now: nowFn(),
          });

          store.saveAdjudication(ctx.tenantId, adjudication, {
            actorPrincipalId: ctx.principal.principalId,
            correlationId: ctx.correlationId,
            sourceRef: adjudication.sourceRefs[0] ?? persisted.fixtureId,
          });
          adjudicationRecord = redactKaliLabValue(
            adjudication as unknown as Record<string, unknown>
          );
        }

        const auditId = `audit-${persisted.analysisId}`;
        setAuditRunIndex(auditId, {
          auditId,
          analysisId: persisted.analysisId,
          tenantId: ctx.tenantId,
        });
        setAuditRunIndex(persisted.analysisId, {
          auditId,
          analysisId: persisted.analysisId,
          tenantId: ctx.tenantId,
        });

        const redactedAnalysis = redactKaliLabValue(
          persisted as unknown as Record<string, unknown>
        );
        const redactedEvidence = redactKaliLabValue(
          persisted.evidence as unknown as Array<Record<string, unknown>>
        );
        const redactedSpecs = redactKaliLabValue(
          (persisted.remediationSpecs ?? []) as unknown as Array<
            Record<string, unknown>
          >
        );

        return {
          auditId,
          runId: auditId,
          analysisId: persisted.analysisId,
          tenantId: ctx.tenantId,
          fixtureId: persisted.fixtureId,
          status: persisted.status,
          idempotentReplay,
          stored: true as const,
          redacted: true as const,
          findingCount: Array.isArray(persisted.paths)
            ? persisted.paths.length
            : 0,
          evidenceIds: [...persisted.evidenceIds],
          analysis: redactedAnalysis,
          evidence: redactedEvidence,
          adjudication: adjudicationRecord,
          remediationSpecs: redactedSpecs,
          mode: 'LAB' as const,
          productionTested: false as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
          externalExecution: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const auditGetCapability = defineCapability({
    id: 'security.audit.get',
    title: 'Continuous Security Audit Get (Tenant-Isolated)',
    description:
      'Retrieves a persisted, redacted security audit run (analysis, evidence, adjudications, remediationSpecs, decisionHistory) strictly scoped to the caller tenantId.',
    inputSchema: AuditGetInputSchema,
    outputSchema: AuditGetOutputSchema,
    access: {
      requiredScopes: ['security:read'],
      costUnits: 1,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const rawId = (input.auditId ?? input.analysisId ?? '').trim();
        const indexed = auditRunIndex.get(rawId);
        if (indexed && indexed.tenantId !== ctx.tenantId) {
          throw new TenantIsolationError(
            `Cross-tenant access denied for auditId '${rawId}'`
          );
        }

        const targetAnalysisId =
          indexed?.analysisId ??
          (rawId.startsWith('audit-') ? rawId.slice('audit-'.length) : rawId);

        const context = store.getAnalysisWithContext(
          ctx.tenantId,
          targetAnalysisId
        );
        if (!context) {
          throw new ActionEngineError(
            'NOT_FOUND',
            `Audit '${rawId}' not found`,
            { correlationId: ctx.correlationId }
          );
        }

        const resolvedAuditId =
          indexed?.auditId ?? `audit-${context.analysis.analysisId}`;

        return {
          auditId: resolvedAuditId,
          analysisId: context.analysis.analysisId,
          tenantId: ctx.tenantId,
          status: context.analysis.status,
          redacted: true as const,
          analysis: redactKaliLabValue(
            context.analysis as unknown as Record<string, unknown>
          ),
          evidence: redactKaliLabValue(
            context.evidence as unknown as Array<Record<string, unknown>>
          ),
          adjudications: redactKaliLabValue(
            context.adjudications as unknown as Array<Record<string, unknown>>
          ),
          remediationSpecs: redactKaliLabValue(
            context.remediationSpecs as unknown as Array<
              Record<string, unknown>
            >
          ),
          decisionHistory: redactKaliLabValue(
            context.decisionHistory as unknown as Array<Record<string, unknown>>
          ),
          mode: 'LAB' as const,
          productionTested: false as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
          externalExecution: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const evidenceGetCapability = defineCapability({
    id: 'security.evidence.get',
    title: 'Security Evidence Get (Tenant-Isolated & Redacted)',
    description:
      'Retrieves persisted, redacted ChainBreakEvidence records by evidenceId and/or analysisId strictly scoped to the caller tenantId.',
    inputSchema: EvidenceGetInputSchema,
    outputSchema: EvidenceGetOutputSchema,
    access: {
      requiredScopes: ['security:read'],
      costUnits: 1,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const requestedEvId = input.evidenceId?.trim() || null;
        const requestedAnalysisId = input.analysisId?.trim() || null;

        // 1. Check direct evidenceId ownership via typed CompanyBrainStore helper
        if (requestedEvId) {
          const directEv = store.getEvidenceById(ctx.tenantId, requestedEvId);
          if (directEv) {
            if (
              requestedAnalysisId &&
              requestedAnalysisId !== directEv.analysisId
            ) {
              // Ensure requestedAnalysisId also belongs to caller tenant or fail closed
              store.getEvidenceForAnalysis(ctx.tenantId, requestedAnalysisId);
              throw new ActionEngineError(
                'NOT_FOUND',
                `Evidence '${requestedEvId}' does not belong to analysis '${requestedAnalysisId}'`,
                { correlationId: ctx.correlationId }
              );
            }

            const redactedEv = redactKaliLabValue(
              directEv as unknown as Record<string, unknown>
            );
            return {
              tenantId: ctx.tenantId,
              analysisId: directEv.analysisId,
              evidenceId: requestedEvId,
              redacted: true as const,
              verified: Boolean(redactedEv.verified),
              evidence: [redactedEv],
              mode: 'LAB' as const,
              productionTested: false as const,
              mergeAllowed: false as const,
              deployAllowed: false as const,
              externalExecution: false as const,
            };
          }
        }

        // 2. Lookup by analysisId (enforces row ownership in CompanyBrainStore)
        if (requestedAnalysisId) {
          const analysis = store.getAnalysis(ctx.tenantId, requestedAnalysisId);
          if (!analysis) {
            throw new ActionEngineError(
              'NOT_FOUND',
              `Analysis '${requestedAnalysisId}' not found`,
              { correlationId: ctx.correlationId }
            );
          }
          const evList = store.getEvidenceForAnalysis(
            ctx.tenantId,
            requestedAnalysisId
          );
          const filtered = requestedEvId
            ? evList.filter((e) => e.evidenceId === requestedEvId)
            : evList;

          if (filtered.length === 0) {
            throw new ActionEngineError(
              'NOT_FOUND',
              `Evidence '${requestedEvId ?? requestedAnalysisId}' not found`,
              { correlationId: ctx.correlationId }
            );
          }

          const redactedList = redactKaliLabValue(
            filtered as unknown as Array<Record<string, unknown>>
          );
          return {
            tenantId: ctx.tenantId,
            analysisId: requestedAnalysisId,
            evidenceId:
              requestedEvId ??
              (redactedList.length === 1
                ? String(redactedList[0].evidenceId ?? '')
                : null),
            redacted: true as const,
            verified: redactedList.every((e) => Boolean(e.verified)),
            evidence: redactedList,
            mode: 'LAB' as const,
            productionTested: false as const,
            mergeAllowed: false as const,
            deployAllowed: false as const,
            externalExecution: false as const,
          };
        }

        throw new ActionEngineError(
          'NOT_FOUND',
          `Evidence '${requestedEvId ?? 'unknown'}' not found`,
          { correlationId: ctx.correlationId }
        );
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const kaliRunStore = options.kaliRunStore ?? new KaliLabRunStore();
  const GenericKaliOutputSchema = z.record(z.unknown());
  const runKaliLabActionForCtx = async (
    actionId: KaliLabActionId | string,
    input: Record<string, unknown>,
    ctx: {
      tenantId: string;
      principal: { principalId: string };
      correlationId: string;
      budgetRemainingMs: number;
    }
  ): Promise<Record<string, unknown>> => {
    try {
      return (await executeKaliLabSyntheticAction(actionId, input, {
        workspaceRoot: options.workspaceRoot,
        now: options.now,
        tenantId: ctx.tenantId,
        principalId: ctx.principal.principalId,
        correlationId: ctx.correlationId,
        budgetRemainingMs: ctx.budgetRemainingMs,
        runStore: kaliRunStore,
      })) as unknown as Record<string, unknown>;
    } catch (err) {
      if (err instanceof KaliSecurityError) {
        throw mapKaliSecurityError(err, ctx.correlationId);
      }
      throw new ActionEngineError(
        'EXECUTION_FAILED',
        err instanceof Error ? err.message : 'Kali security action failed',
        { correlationId: ctx.correlationId }
      );
    }
  };

  const kaliLabCapabilities = [
    defineCapability({
      id: 'security.kali.lab_run',
      title: 'Kali LAB_SYNTHETIC Enumerated Verification Run',
      description:
        'Executes an enumerated Kali LAB_SYNTHETIC verification action (service_inventory, tls_review, web_passive_baseline, local_code_scan) with strict scopeRef, targetRef, budgetRef, zero raw shell, static `--` argv, and secret redaction.',
      inputSchema: KaliLabRunInputSchema,
      outputSchema: GenericKaliOutputSchema,
      access: {
        requiredScopes: ['security:analyze'],
        costUnits: 15,
        timeoutMs: 30_000,
      },
      annotations: {
        readOnly: false,
        destructive: false,
        idempotent: true,
        openWorld: false,
      },
      async run(input, ctx) {
        return runKaliLabActionForCtx(
          input.actionId,
          input as unknown as Record<string, unknown>,
          ctx
        );
      },
    }),
    defineCapability({
      id: 'security.kali.service_inventory',
      title: 'Kali LAB_SYNTHETIC Service Inventory',
      description:
        'Runs bounded LAB_SYNTHETIC TCP connect service inventory on allowlisted loopback/localnet targets using static `--` argv and redacts all banners/findings.',
      inputSchema: KaliServiceInventoryInputSchema,
      outputSchema: GenericKaliOutputSchema,
      access: {
        requiredScopes: ['security:analyze'],
        costUnits: 10,
        timeoutMs: 30_000,
      },
      annotations: {
        readOnly: true,
        destructive: false,
        idempotent: true,
        openWorld: false,
      },
      async run(input, ctx) {
        return runKaliLabActionForCtx(
          'service_inventory',
          input as unknown as Record<string, unknown>,
          ctx
        );
      },
    }),
    defineCapability({
      id: 'security.kali.tls_review',
      title: 'Kali LAB_SYNTHETIC TLS Posture Review',
      description:
        'Runs non-destructive LAB_SYNTHETIC TLS cipher and protocol posture review on allowlisted loopback/localnet targets.',
      inputSchema: KaliTlsReviewInputSchema,
      outputSchema: GenericKaliOutputSchema,
      access: {
        requiredScopes: ['security:analyze'],
        costUnits: 10,
        timeoutMs: 30_000,
      },
      annotations: {
        readOnly: true,
        destructive: false,
        idempotent: true,
        openWorld: false,
      },
      async run(input, ctx) {
        return runKaliLabActionForCtx(
          'tls_review',
          input as unknown as Record<string, unknown>,
          ctx
        );
      },
    }),
    defineCapability({
      id: 'security.kali.web_passive_baseline',
      title: 'Kali LAB_SYNTHETIC Web Passive Baseline',
      description:
        'Runs passive HTTP security header and CORS hygiene baseline assessment on allowlisted loopback/localnet targets.',
      inputSchema: KaliWebPassiveBaselineInputSchema,
      outputSchema: GenericKaliOutputSchema,
      access: {
        requiredScopes: ['security:analyze'],
        costUnits: 10,
        timeoutMs: 30_000,
      },
      annotations: {
        readOnly: true,
        destructive: false,
        idempotent: true,
        openWorld: false,
      },
      async run(input, ctx) {
        return runKaliLabActionForCtx(
          'web_passive_baseline',
          input as unknown as Record<string, unknown>,
          ctx
        );
      },
    }),
    defineCapability({
      id: 'security.kali.local_code_scan',
      title: 'Kali LAB_SYNTHETIC Airgapped Local Code & Dependency Scan',
      description:
        'Runs airgapped (--net=none) local workspace manifest and configuration scan with strict path containment and secret redaction.',
      inputSchema: KaliLocalCodeScanInputSchema,
      outputSchema: GenericKaliOutputSchema,
      access: {
        requiredScopes: ['security:analyze'],
        costUnits: 15,
        timeoutMs: 45_000,
      },
      annotations: {
        readOnly: true,
        destructive: false,
        idempotent: true,
        openWorld: false,
      },
      async run(input, ctx) {
        return runKaliLabActionForCtx(
          'local_code_scan',
          input as unknown as Record<string, unknown>,
          ctx
        );
      },
    }),
    defineCapability({
      id: 'security.kali.get_run',
      title: 'Kali LAB_SYNTHETIC Tenant-Isolated Run Lookup',
      description:
        'Retrieves a persisted, redacted Kali LAB_SYNTHETIC verification run strictly scoped to the authenticated caller tenantId.',
      inputSchema: KaliGetRunInputSchema,
      outputSchema: GenericKaliOutputSchema,
      access: {
        requiredScopes: ['security:read'],
        costUnits: 1,
        timeoutMs: 5_000,
      },
      annotations: {
        readOnly: true,
        destructive: false,
        idempotent: true,
        openWorld: false,
      },
      async run(input, ctx) {
        try {
          const run = kaliRunStore.getRun(ctx.tenantId, input.runId);
          return {
            runId: run.runId,
            tenantId: run.tenantId,
            actionId: run.actionId,
            profile: run.profile,
            mode: 'LAB' as const,
            executionMode: run.executionMode,
            redacted: true as const,
            productionTested: false as const,
            mergeAllowed: false as const,
            deployAllowed: false as const,
            externalExecution: false as const,
            run: run as unknown as Record<string, unknown>,
          };
        } catch (err) {
          throw mapDomainError(err, ctx);
        }
      },
    }),
  ];

  const gateInventoriesDir = options.gateInventoriesDir ?? defaultGateInventoriesDir();
  const loadGateInventory = (
    inventoryId: (typeof GATE_INVENTORY_IDS)[number],
    ctx: CapabilityRunContext
  ): { inventory: GateInventory; synthetic: boolean } => {
    try {
      const raw = JSON.parse(
        fs.readFileSync(path.join(gateInventoriesDir, `${inventoryId}.json`), 'utf8')
      ) as GateInventory & { synthetic?: boolean };
      if (raw.appId !== inventoryId || !Array.isArray(raw.routes)) {
        throw new Error(`Inventory '${inventoryId}' does not match its file`);
      }
      return { inventory: { appId: raw.appId, routes: raw.routes }, synthetic: raw.synthetic === true };
    } catch (err) {
      throw new ActionEngineError(
        'EXECUTION_FAILED',
        `Gate inventory '${inventoryId}' could not be loaded: ${err instanceof Error ? err.message : String(err)}`,
        { correlationId: ctx.correlationId, publicMessage: 'Gate inventory unavailable' }
      );
    }
  };

  const gatePlanCapability = defineCapability({
    id: 'security.gate.plan',
    title: 'Anti-Scan Gate Plan',
    description:
      'Builds an anti-scan gate specification for a LAB route inventory: guarded routes, exemptions, decoys that do not collide with real routes, proof-of-work ladder, rollout phases and configuration snippets. A proposal only: requires human approval.',
    inputSchema: GatePlanInputSchema,
    outputSchema: GatePlanOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 2,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      const { inventory, synthetic } = loadGateInventory(input.inventoryId, ctx);
      const spec = planScanGate(inventory, { targetMode: input.targetMode ?? 'SUSPECT' });
      return {
        inventoryId: input.inventoryId,
        synthetic,
        spec: spec as unknown as Record<string, unknown>,
        specSha256: spec.specSha256,
        mode: 'LAB' as const,
        requiresHumanApproval: true as const,
        autoApplyAllowed: false as const,
        mergeAllowed: false as const,
        deployAllowed: false as const,
      };
    },
  });

  const gateVerifyCapability = defineCapability({
    id: 'security.gate.verify',
    title: 'Anti-Scan Gate LAB Verification',
    description:
      'Rebuilds the gate specification server-side and runs synthetic traffic against it in memory (scanner, legitimate session, second tenant, crawler, proof-of-work solver). Returns a Merkle-rooted receipt; VERIFIED_IN_LAB only when the scanner is contained and the other profiles are unaffected.',
    inputSchema: GatePlanInputSchema,
    outputSchema: GateVerifyOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 5,
      timeoutMs: 15_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      const { inventory, synthetic } = loadGateInventory(input.inventoryId, ctx);
      const spec = planScanGate(inventory, { targetMode: input.targetMode ?? 'SUSPECT' });
      const receipt = verifyScanGate(spec);
      return {
        inventoryId: input.inventoryId,
        synthetic,
        status: receipt.status,
        specSha256: receipt.specSha256,
        merkleRoot: receipt.merkleRoot,
        leafCount: receipt.leafCount,
        profiles: receipt.profiles as unknown as Array<Record<string, unknown>>,
        checks: receipt.checks,
        gateStats: receipt.gateStats as unknown as Record<string, unknown>,
        releaseDecision: receipt.releaseDecision,
        mode: 'LAB' as const,
        requiresHumanApproval: true as const,
        autoApplyAllowed: false as const,
        mergeAllowed: false as const,
        deployAllowed: false as const,
        externalExecution: false as const,
      };
    },
  });

  // Builds the specification from routes the caller sent. Nothing is read from disk or kept.
  const planCustomerInventory = (
    input: z.infer<typeof GateInventoryInputSchema>,
    ctx: CapabilityRunContext
  ): { spec: GateSpec; routeCount: number } => {
    const refuse = (message: string): never => {
      throw new ActionEngineError('INPUT_INVALID', message, { correlationId: ctx.correlationId });
    };
    if (input.routes.length < 1 || input.routes.length > CUSTOMER_INVENTORY_LIMITS.maxRoutes) {
      refuse(`Inventory must list 1 to ${CUSTOMER_INVENTORY_LIMITS.maxRoutes} routes`);
    }
    const parsed = z.array(GateInventoryRouteSchema).safeParse(input.routes);
    if (!parsed.success) {
      // Field path and error kind only: the received value is never echoed.
      const issues = parsed.error.errors.slice(0, 8)
        .map((issue) => `routes.${issue.path.join('.')}: ${issue.code}`);
      return refuse(`Inventory does not match the route format (${issues.join('; ')})`);
    }
    const inventory: GateInventory = { appId: input.inventoryId, routes: parsed.data };
    return {
      spec: planScanGate(inventory, { targetMode: input.targetMode ?? 'SUSPECT' }),
      routeCount: parsed.data.length,
    };
  };
  const customerGateResult = {
    dataSource: 'CUSTOMER_INVENTORY' as const,
    stored: false as const,
    mode: 'LAB' as const,
    requiresHumanApproval: true as const,
    autoApplyAllowed: false as const,
    mergeAllowed: false as const,
    deployAllowed: false as const,
    externalExecution: false as const,
  };

  const gatePlanInventoryCapability = defineCapability({
    id: 'security.gate.plan_inventory',
    title: 'Anti-Scan Gate Plan For A Customer Inventory',
    description:
      'Plans an anti-scan gate for a route inventory submitted by the caller and returns a summary: how each route is guarded, exemptions, rollout phases and route problems. The detection rules are not part of the answer. Computed in memory; the inventory is not stored and nothing is executed against customer systems. A proposal only: requires human approval.',
    inputSchema: GateInventoryInputSchema,
    outputSchema: GateInventoryPlanOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 2,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      const { spec, routeCount } = planCustomerInventory(input, ctx);
      return {
        inventoryId: input.inventoryId,
        routeCount,
        spec: summarizeGatePlan(spec),
        specSha256: spec.specSha256,
        ...customerGateResult,
      };
    },
  });

  const gateVerifyInventoryCapability = defineCapability({
    id: 'security.gate.verify_inventory',
    title: 'Anti-Scan Gate Synthetic Verification For A Customer Inventory',
    description:
      'Rebuilds the gate specification from the submitted route inventory and runs synthetic traffic against it in memory (scanner, legitimate session, second tenant, crawler, proof-of-work solver). No request leaves the server. Returns a Merkle-rooted receipt; VERIFIED_IN_LAB only when the scanner is contained and the other profiles are unaffected. It does not prove behavior of the deployed application.',
    inputSchema: GateInventoryInputSchema,
    outputSchema: GateInventoryVerifyOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 5,
      timeoutMs: 15_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      const { spec, routeCount } = planCustomerInventory(input, ctx);
      // Off the main thread: a verification never holds the requests of other customers, and the
      // time limit of this capability really stops it.
      const receipt = await verifyScanGateInWorker(spec, { signal: ctx.signal }).catch((err: unknown) => {
        const busy = err instanceof GateVerificationBusyError;
        throw new ActionEngineError('EXECUTION_FAILED', `Gate verification failed: ${err instanceof Error ? err.message : String(err)}`, {
          correlationId: ctx.correlationId,
          publicMessage: busy ? 'Too many gate verifications are waiting; try again in a moment' : 'Gate verification could not be completed',
        });
      });
      return {
        inventoryId: input.inventoryId,
        routeCount,
        status: receipt.status,
        specSha256: receipt.specSha256,
        merkleRoot: receipt.merkleRoot,
        leafCount: receipt.leafCount,
        profiles: summarizeGateProfiles(receipt),
        checks: receipt.checks,
        releaseDecision: receipt.releaseDecision,
        ...customerGateResult,
      };
    },
  });

  const reviewResponsesCapability = defineCapability({
    id: 'security.routes.review_responses',
    title: 'Sensitive Fields In Route Responses',
    description:
      'Warns when a route returns sensitive data (CPF, password, token, card, health data, contact data). Send inventoryId and routes, each with path, methods, authenticated and responseFields: the field names found in the code, such as "customer.cpf", or { name, contains, masked } when the name does not say what the field holds. Send names only, never values. Computed in memory; nothing is stored and no customer system is called. It reviews what was declared, not what the deployed route returns, and it does not check whether one user can read the record of another.',
    inputSchema: ResponseReviewInputSchema,
    outputSchema: ResponseReviewOutputSchema,
    access: {
      requiredScopes: ['security:analyze'],
      costUnits: 2,
      timeoutMs: 5_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      const refuse = (message: string): never => {
        throw new ActionEngineError('INPUT_INVALID', message, { correlationId: ctx.correlationId });
      };
      const { maxRoutes, maxFields } = RESPONSE_REVIEW_LIMITS;
      if (input.routes.length < 1 || input.routes.length > maxRoutes) refuse(`Send 1 to ${maxRoutes} routes`);
      const parsed = z.array(ResponseRouteSchema).safeParse(input.routes);
      if (!parsed.success) {
        const issues = parsed.error.errors.slice(0, 8).map((issue) => `routes.${issue.path.join('.')}: ${issue.code}`);
        return refuse(`Routes do not match the expected format; responseFields takes field names, never values (${issues.join('; ')})`);
      }
      if (parsed.data.reduce((total, route) => total + route.responseFields.length, 0) > maxFields) {
        refuse(`Send up to ${maxFields} fields per call`);
      }
      return { inventoryId: input.inventoryId, ...reviewResponseFields(parsed.data), ...customerGateResult };
    },
  });

  const tasksSyncCapability = defineCapability({
    id: 'security.tasks.sync',
    title: 'Sync Findings To Tasks',
    description:
      'Tracks findings locally for this tenant. LAB never contacts Linear or Slack.',
    inputSchema: TasksSyncInputSchema,
    outputSchema: TasksSyncOutputSchema,
    access: {
      requiredScopes: ['security:remediate'],
      costUnits: 3,
      timeoutMs: 30_000,
    },
    annotations: {
      readOnly: false,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(input, ctx) {
      try {
        const analysis = SecurityAnalysisSchema.parse(store.getAnalysisOrThrow(ctx.tenantId, input.analysisId));
        const synced: z.infer<typeof TasksSyncOutputSchema>['tasks'] = [];
        // Plans without integrations keep tasks local: nothing leaves for Linear, Slack or email.
        const excluded = options.plans && !options.plans.integrationsAllowed(ctx.tenantId);
        for (const path of analysis.paths) {
          const ticket = ticketFromPath(ctx.tenantId, path, analysis);
          const previous = tasks.registry.get(ctx.tenantId, ticket.fingerprint);
          const record: TaskRecord = {
            fingerprint: ticket.fingerprint,
            severity: severityOf(path.riskRecommendation),
            title: ticket.title,
            analysisId: analysis.analysisId,
            pathId: path.pathId,
            status: previous?.status ?? 'OPEN',
            linear: null,
            updatedAt: previous?.analysisId === analysis.analysisId ? previous.updatedAt : nowFn(),
          };
          tasks.registry.put(ctx.tenantId, record);
          synced.push({
            ...record,
            linearResult: { state: excluded ? 'PLAN_NOT_INCLUDED' : tasks.integrations.linear },
            slackResult: { state: excluded ? 'PLAN_NOT_INCLUDED' : tasks.integrations.slack },
            emailResult: { state: excluded ? 'PLAN_NOT_INCLUDED' : tasks.integrations.email },
          });
        }
        return {
          analysisId: analysis.analysisId,
          tasks: synced,
          integrations: tasks.integrations,
          closesIssues: false as const,
          mode: 'LAB' as const,
          mergeAllowed: false as const,
          deployAllowed: false as const,
        };
      } catch (err) {
        throw mapDomainError(err, ctx);
      }
    },
  });

  const tasksListCapability = defineCapability({
    id: 'security.tasks.list',
    title: 'List Pending Security Tasks',
    description:
      'Lists tasks held in memory for this tenant. No external requests.',
    inputSchema: StatusInputSchema,
    outputSchema: TasksListOutputSchema,
    access: {
      requiredScopes: ['security:read'],
      costUnits: 1,
      timeoutMs: 15_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(_input, ctx) {
      const local = tasks.registry.list(ctx.tenantId);
      const listed = local.map((t) => ({ ...t, linearState: null }));
      return {
        tasks: listed,
        pending: listed.filter((t) => t.status === 'OPEN').length,
        integrations: tasks.integrations,
        mode: 'LAB' as const,
      };
    },
  });

  const deliveries = options.deliveries;
  const deliveryLocks = {
    requiresHumanApproval: true as const,
    approvalChannel: 'EMAIL_TO_REGISTERED_APPROVER' as const,
    closesIssues: false as const,
    autoApplyAllowed: false as const,
    mergeAllowed: false as const,
    deployAllowed: false as const,
  };
  const deliveryError = (err: unknown, ctx: CapabilityRunContext): ActionEngineError => {
    if (err instanceof DeliveryError) {
      const code = err.code === 'INVALID_INPUT' ? 'INPUT_INVALID'
        : err.code === 'NOT_FOUND' ? 'NOT_FOUND'
        : err.code === 'EMAIL_FAILED' ? 'EXECUTION_FAILED' : 'FORBIDDEN';
      return new ActionEngineError(code, err.message, { publicMessage: err.message, correlationId: ctx.correlationId });
    }
    return mapDomainError(err, ctx);
  };

  const deliveriesProposeCapability = defineCapability({
    id: 'security.deliveries.propose',
    title: 'Propose An External Delivery',
    description:
      'Asks a person at the customer to approve creating a Linear issue and/or a Slack alert for one finding. Nothing is sent by this call: the registered approver receives an email and decides. The caller never receives the approval link.',
    inputSchema: DeliveriesProposeInputSchema,
    outputSchema: DeliveriesProposeOutputSchema,
    access: {
      requiredScopes: ['security:remediate'],
      costUnits: 5,
      timeoutMs: 30_000,
    },
    annotations: {
      readOnly: false,
      destructive: false,
      idempotent: true,
      openWorld: true,
    },
    async run(input, ctx) {
      try {
        if (!deliveries) {
          throw new ActionEngineError('FORBIDDEN', 'Deliveries are not enabled', { correlationId: ctx.correlationId });
        }
        if (options.plans && !options.plans.integrationsAllowed(ctx.tenantId)) {
          throw new ActionEngineError('FORBIDDEN', 'Plan without integrations', {
            publicMessage: 'This plan does not include Linear or Slack deliveries',
            correlationId: ctx.correlationId,
          });
        }
        const analysis = SecurityAnalysisSchema.parse(store.getAnalysisOrThrow(ctx.tenantId, input.analysisId));
        const path = analysis.paths.find((candidate) => candidate.pathId === input.pathId);
        if (!path) {
          throw new ActionEngineError('NOT_FOUND', 'Path not found in this analysis', { correlationId: ctx.correlationId });
        }
        const proposed = await deliveries.propose({
          tenantId: ctx.tenantId,
          principalId: ctx.principal.principalId,
          analysisId: analysis.analysisId,
          pathId: path.pathId,
          ticket: ticketFromPath(ctx.tenantId, path, analysis),
          targets: input.targets,
        });
        return { ...proposed, ...deliveryLocks };
      } catch (err) {
        throw deliveryError(err, ctx);
      }
    },
  });

  const deliveriesListCapability = defineCapability({
    id: 'security.deliveries.list',
    title: 'List External Deliveries',
    description:
      'Lists the deliveries proposed for this customer and whether a person approved, refused or let each one expire. No external requests.',
    inputSchema: StatusInputSchema,
    outputSchema: DeliveriesListOutputSchema,
    access: {
      requiredScopes: ['security:read'],
      costUnits: 1,
      timeoutMs: 15_000,
    },
    annotations: {
      readOnly: true,
      destructive: false,
      idempotent: true,
      openWorld: false,
    },
    async run(_input, ctx) {
      if (!deliveries) {
        throw new ActionEngineError('FORBIDDEN', 'Deliveries are not enabled', { correlationId: ctx.correlationId });
      }
      return { deliveries: deliveries.list(ctx.tenantId), ...deliveryLocks };
    },
  });
  const customerTools = [
    ...(customerGraphs ? [analyzeGraphCapability] : []),
    ...(options.customerInventories ? [gatePlanInventoryCapability, gateVerifyInventoryCapability, reviewResponsesCapability] : []),
    ...(deliveries ? [deliveriesProposeCapability, deliveriesListCapability] : []),
  ];

  // Register only the capabilities used by the selected transport.
  const policyTools = [analyzeCapability, getCapability, evidenceGetCapability, remediationSpecCapability];
  const labTools = [analyzeCapability, getCapability, judgeEvaluateCapability, remediationSpecCapability,
    statusCapability, auditStartCapability, auditGetCapability, evidenceGetCapability];
  const catalog = options.defenseMemory
    ? [...policyTools, ...incidentTools(options.defenseMemory), ...repository]
    : options.publicDemo ? [...labTools, ...customerTools] : [
        ...labTools, ...customerTools, gatePlanCapability, gateVerifyCapability, tasksSyncCapability, tasksListCapability,
        ...kaliLabCapabilities,
      ];

  const engine = createEngine({
    name: engineName,
    version: engineVersion,
    capabilities: catalog,
    defaultTimeoutMs: options.defaultTimeoutMs,
    defaultMaxCostUnits: options.defaultMaxCostUnits,
    onAuditEvent: options.onAuditEvent,
    ...(options.plans ? { admit: (request) => options.plans!.admit(request) } : {}),
  });

  return {
    engine,
    store,
    kaliRunStore,
    close: () => {
      if (ownsStore) {
        store.close();
      }
    },
  };
}

export function createSecurityActionEngine(
  options: CreateSecurityActionEngineOptions = {}
): SecurityActionEngine {
  return createSecurityActionRuntime(options).engine;
}
