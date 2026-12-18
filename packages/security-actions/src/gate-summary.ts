/**
 * @file packages/security-actions/src/gate-summary.ts
 * @description What a customer sees of a gate plan and of its verification. The rules of the gate
 * (decoys, proof-of-work ladder, ceiling, restriction time, configuration) and the exact points at
 * which the synthetic scanner was stopped stay on the server. Fields are copied one by one and the
 * schemas are strict, so a field added to the full specification never reaches a customer by accident.
 */

import { z } from 'zod/v3';
import type { GateSpec, GateVerification } from '../../runtime-guardian/dist/scan-gate/index.js';

const GateModeSchema = z.enum(['OBSERVE', 'SUSPECT', 'ALL']);

export const CustomerGatePlanSchema = z
  .object({
    summaryVersion: z.literal('scriptkitty.scan-gate.summary.v1'),
    appId: z.string(),
    targetMode: GateModeSchema,
    routes: z.array(
      z
        .object({
          path: z.string(),
          methods: z.array(z.string()),
          kind: z.enum(['page', 'api', 'machine', 'health']),
          mode: z.union([GateModeSchema, z.literal('EXEMPT')]),
          challengeAs: z.enum(['PAGE', 'JSON', 'NONE']),
          reason: z.string(),
        })
        .strict()
    ),
    exemptPaths: z.array(z.string()),
    robotPaths: z.array(z.string()),
    rollout: z.array(z.object({ phase: z.number().int(), mode: GateModeSchema, exitCriteria: z.string() }).strict()),
    failureMode: z
      .object({ verdictWhenGateDown: z.literal('INCONCLUSIVE'), trafficWhenGateDown: z.literal('CLIENT_DECISION') })
      .strict(),
    issues: z.array(
      z
        .object({ code: z.enum(['RESERVED_PATH', 'INVALID_PATH', 'DUPLICATE_ROUTE']), path: z.string(), message: z.string() })
        .strict()
    ),
  })
  .strict();

export type CustomerGatePlan = z.infer<typeof CustomerGatePlanSchema>;

export const CustomerGateProfileSchema = z
  .object({
    profile: z.enum(['scanner', 'legitimate', 'other-tenant', 'crawler', 'solver']),
    challenged: z.boolean(),
    restricted: z.boolean(),
    /** Every response this profile received was a success. */
    onlySuccess: z.boolean(),
  })
  .strict();

export type CustomerGateProfile = z.infer<typeof CustomerGateProfileSchema>;

/** Example: summarizeGatePlan(planScanGate(inventory)).exemptPaths */
export function summarizeGatePlan(spec: GateSpec): CustomerGatePlan {
  return {
    summaryVersion: 'scriptkitty.scan-gate.summary.v1',
    appId: spec.appId,
    targetMode: spec.targetMode,
    routes: spec.routes.map(({ path, methods, kind, mode, challengeAs, reason }) => ({ path, methods, kind, mode, challengeAs, reason })),
    exemptPaths: spec.exemptPaths,
    robotPaths: spec.robotPaths,
    rollout: spec.rollout.map(({ phase, mode, exitCriteria }) => ({ phase, mode, exitCriteria })),
    failureMode: {
      verdictWhenGateDown: spec.failureMode.verdictWhenGateDown,
      trafficWhenGateDown: spec.failureMode.trafficWhenGateDown,
    },
    // A decoy collision is already resolved in the plan. Reporting it would let a caller find the
    // decoys by submitting candidate paths.
    issues: spec.issues.flatMap(({ code, path, message }) => (code === 'TRAP_COLLISION' ? [] : [{ code, path, message }])),
  };
}

export function summarizeGateProfiles(receipt: GateVerification): CustomerGateProfile[] {
  return receipt.profiles.map((outcome) => ({
    profile: outcome.profile,
    challenged: outcome.firstChallengeAtRequest !== null,
    restricted: outcome.restrictedAtRequest !== null,
    onlySuccess: Object.keys(outcome.statuses).every((status) => status.startsWith('2')),
  }));
}
