import { z } from 'zod/v3';
import {
  DefenseDecisionSchema,
  DefenseEventSchema,
  FeedbackSchema,
  DefensePolicySchema,
  type DefenseMemory,
} from '../../company-context/dist/index.js';
import { defineCapability, ActionEngineError } from './engine.js';

export function incidentTools(journal: DefenseMemory) {
  function tool<Input extends z.ZodTypeAny, Output extends z.ZodTypeAny>(
    id: string,
    role: string,
    description: string,
    inputSchema: Input,
    outputSchema: Output,
    execute: (data: z.output<Input>) => z.output<Output>,
    readOnly = false,
  ) {
    return defineCapability({
      id: 'runtime.' + id,
      title: description,
      description,
      inputSchema,
      outputSchema,
      access: { requiredScopes: ['runtime:' + role] },
      annotations: { readOnly, idempotent: true, openWorld: false },
      run(input, ctx) {
        if (ctx.tenantId !== journal.policy.tenantId)
          throw new ActionEngineError('FORBIDDEN', 'Wrong tenant');
        return execute(input);
      },
    });
  }
  const review = z.object({ episodeId: z.string().uuid(), verdict: FeedbackSchema }).strict();
  const report = z.object({
    policy: DefensePolicySchema,
    episodes: z.array(z.record(z.unknown())),
    observationsLastHour: z.array(z.record(z.unknown())),
    productionTested: z.literal(false),
  });
  return [
    tool(
      'inspect',
      'ingress',
      'Check current ingress restrictions',
      DefenseEventSchema.pick({ source: true }).strict(),
      DefenseDecisionSchema,
      (input) => journal.inspect(input.source),
      true,
    ),
    tool(
      'ingress_event',
      'ingress',
      'Report an application denial or a decoy visit',
      DefenseEventSchema.extend({ signal: z.enum(['POLICY_DENIED', 'DECOY_TOUCHED']) }),
      DefenseDecisionSchema,
      ({ signal, ...event }) => journal.record(event, signal),
    ),
    tool(
      'postgres_denial',
      'postgres',
      'Report an insufficient privilege error',
      DefenseEventSchema.extend({ database: z.string().min(1).max(80), sqlState: z.literal('42501') }),
      DefenseDecisionSchema,
      ({ source, eventId, observedAt, database }) => {
        if (database !== journal.policy.postgresDatabase)
          throw new ActionEngineError('FORBIDDEN', 'Database outside policy');
        return journal.record({ source, eventId, observedAt }, 'POSTGRES_PRIVILEGE_DENIED');
      },
    ),
    tool(
      'review_episode',
      'operator',
      'Review a single episode and release false positives',
      review,
      review,
      (data) => journal.review(data.episodeId, data.verdict),
    ),
    tool(
      'report',
      'review',
      'Read recent incidents and hourly telemetry',
      z.object({ limit: z.number().int().positive().max(100).optional() }).strict(),
      report,
      ({ limit }) => ({
        policy: journal.policy,
        productionTested: false as const,
        episodes: journal.recent(limit),
        observationsLastHour: journal.telemetry(),
      }),
      true,
    ),
  ];
}
