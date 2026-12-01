import { z } from 'zod';
import {
  DefenseMemory,
  DefensePolicySchema,
  DefenseSourceSchema,
  DefenseSignalSchema,
  DefenseEventSchema,
  DefenseDecisionSchema,
  EpisodeSchema,
  FeedbackSchema,
} from '../../company-context/dist/index.js';
import { ActionEngineError, defineCapability, type CapabilityRunContext } from './engine.js';

export const RuntimeReportSchema = z.object({
  policy: DefensePolicySchema,
  productionTested: z.literal(false),
  observationsLastHour: z.array(
    z.object({ signal: DefenseSignalSchema, total: z.number(), lastSeen: z.number() }),
  ),
  episodes: z.array(EpisodeSchema),
});

export function runtimeDefenseCapabilities(memory: DefenseMemory) {
  function authorize(ctx: CapabilityRunContext) {
    if (ctx.tenantId !== memory.policy.tenantId)
      throw new ActionEngineError('FORBIDDEN', 'Tenant outside configured scope.');
  }
  return [
    defineCapability({
      id: 'runtime.inspect',
      title: 'Consultar restrição temporária',
      description: 'Returns the current ingress decision for a trusted backend identity.',
      inputSchema: z.object({ source: DefenseSourceSchema }).strict(),
      outputSchema: DefenseDecisionSchema,
      access: { requiredScopes: ['runtime:ingress'] },
      annotations: { readOnly: true },
      run(input, ctx) {
        authorize(ctx);
        return memory.inspect(input.source);
      },
    }),
    defineCapability({
      id: 'runtime.ingress_event',
      title: 'Registrar sinal do ingresso',
      description: 'Records a static decoy visit or an authoritative policy denial from the application.',
      inputSchema: DefenseEventSchema.extend({
        signal: z.enum(['DECOY_TOUCHED', 'POLICY_DENIED']),
      }).strict(),
      outputSchema: DefenseDecisionSchema,
      access: { requiredScopes: ['runtime:ingress'] },
      annotations: { readOnly: false, idempotent: true },
      run({ signal, ...event }, ctx) {
        authorize(ctx);
        return memory.record(event, signal);
      },
    }),
    defineCapability({
      id: 'runtime.postgres_denial',
      title: 'Registrar recusa do PostgreSQL',
      description:
        'Accepts SQLSTATE 42501 from a trusted database sensor, scoped to the configured database.',
      inputSchema: DefenseEventSchema.extend({
        database: DefensePolicySchema.shape.postgresDatabase.unwrap(),
        sqlState: z.literal('42501'),
      }).strict(),
      outputSchema: DefenseDecisionSchema,
      access: { requiredScopes: ['runtime:postgres'] },
      annotations: { readOnly: false, idempotent: true },
      run({ database, sqlState: _code, ...event }, ctx) {
        authorize(ctx);
        if (database !== memory.policy.postgresDatabase)
          throw new ActionEngineError('FORBIDDEN', 'Database outside configured scope.');
        return memory.record(event, 'POSTGRES_PRIVILEGE_DENIED');
      },
    }),
    defineCapability({
      id: 'runtime.review_episode',
      title: 'Registrar revisão do incidente',
      description:
        'Records an operator verdict. A false positive releases this episode and informs future review.',
      inputSchema: z.object({ episodeId: z.string().uuid(), verdict: FeedbackSchema }).strict(),
      outputSchema: z.object({ episodeId: z.string().uuid(), verdict: FeedbackSchema }),
      access: { requiredScopes: ['runtime:operator'] },
      annotations: { readOnly: false, idempotent: true },
      run({ episodeId, verdict }, ctx) {
        authorize(ctx);
        return memory.review(episodeId, verdict);
      },
    }),
    defineCapability({
      id: 'runtime.report',
      title: 'Revisar incidentes e recorrência',
      description:
        'Shows company policy, signal counts over the last hour and correlated episodes from the last seven days.',
      inputSchema: z.object({ limit: z.number().int().min(1).max(100).optional() }).strict(),
      outputSchema: RuntimeReportSchema,
      access: { requiredScopes: ['runtime:review'] },
      annotations: { readOnly: true },
      run({ limit }, ctx) {
        authorize(ctx);
        return {
          policy: memory.policy,
          observationsLastHour: memory.telemetry(),
          episodes: memory.recent(limit),
          productionTested: false as const,
        };
      },
    }),
  ];
}
