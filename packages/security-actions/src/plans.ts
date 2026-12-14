/**
 * @file packages/security-actions/src/plans.ts
 * @description Subscription plans and their limits, enforced by the action engine per tenant.
 * Plans approved for the Hack Brasil final (docs/final/DIVISAO_DE_TRABALHO.md): Comunidade, Time,
 * Empresa and Enterprise. A tenant without an assigned plan is on Comunidade: LAB only, no remote
 * MCP and no external integrations (fail closed). Usage is the sum of each action's `costUnits`.
 */

import type { AuthPrincipal } from './engine.js';

export type PlanId = 'community' | 'team' | 'business' | 'enterprise';

export interface PlanEntitlements {
  planId: PlanId;
  name: string;
  /** Monthly price; null when negotiated per contract. */
  priceBrlMonthly: number | null;
  priceUsdMonthly: number | null;
  /** Protected services (repositories or apps); null = by contract. */
  services: number | null;
  /** Monthly ChainBreak analyses included; null = by contract. */
  analysesPerMonth: number | null;
  /** Engine budget per month (an analysis costs 10 units); null = by contract. */
  monthlyCostUnits: number | null;
  /** Linear and Slack. */
  integrations: boolean;
  /** MCP over the internet for ChatGPT, Claude and other clients (OAuth). */
  remoteMcp: boolean;
  /** Apps behind the anti-scan gate; null = all. */
  gateApps: number | null;
  historyDays: number;
  sso: boolean;
}

/** Cost of one analysis in engine units (security.chainbreak.analyze). */
export const ANALYSIS_COST_UNITS = 10;

const units = (analyses: number) => analyses * ANALYSIS_COST_UNITS;

export const PLAN_CATALOG: Readonly<Record<PlanId, PlanEntitlements>> = Object.freeze({
  community: {
    planId: 'community', name: 'Comunidade', priceBrlMonthly: 0, priceUsdMonthly: 0,
    services: 1, analysesPerMonth: 100, monthlyCostUnits: units(100),
    integrations: false, remoteMcp: false, gateApps: 0, historyDays: 7, sso: false,
  },
  team: {
    planId: 'team', name: 'Time', priceBrlMonthly: 490, priceUsdMonthly: 99,
    services: 5, analysesPerMonth: 2_000, monthlyCostUnits: units(2_000),
    integrations: true, remoteMcp: true, gateApps: 3, historyDays: 90, sso: false,
  },
  business: {
    planId: 'business', name: 'Empresa', priceBrlMonthly: 1_990, priceUsdMonthly: 399,
    services: 25, analysesPerMonth: 10_000, monthlyCostUnits: units(10_000),
    integrations: true, remoteMcp: true, gateApps: null, historyDays: 365, sso: true,
  },
  enterprise: {
    planId: 'enterprise', name: 'Enterprise', priceBrlMonthly: null, priceUsdMonthly: null,
    services: null, analysesPerMonth: null, monthlyCostUnits: null,
    integrations: true, remoteMcp: true, gateApps: null, historyDays: 365, sso: true,
  },
});

/** Role carried by principals authenticated over the internet (OAuth). */
export const REMOTE_CLIENT_ROLE = 'oauth-client';

export type AdmitDecision =
  | { allowed: true }
  | { allowed: false; code: 'FORBIDDEN' | 'BUDGET_EXCEEDED'; reason: string };

export interface PlanUsage {
  tenantId: string;
  planId: PlanId;
  month: string;
  usedCostUnits: number;
  monthlyCostUnits: number | null;
  remainingCostUnits: number | null;
}

/** Where monthly usage is kept. Without one, usage lives in memory and resets on restart. */
export interface PlanUsageStore {
  usedCostUnits(tenantId: string, month: string): number;
  addCostUnits(tenantId: string, month: string, costUnits: number): void;
}

/**
 * Plan per tenant and monthly usage. Usage is kept in memory unless a `usageStore` is given; a
 * hosted deployment loads assignments from its billing records at boot and calls `assign` on changes.
 */
export class PlanLedger {
  private readonly assignments = new Map<string, PlanId>();
  private readonly used = new Map<string, number>();
  private readonly now: () => Date;
  private readonly unmetered: ReadonlySet<string>;
  private readonly usageStore?: PlanUsageStore;

  /**
   * `unmeteredTenants`: operator-owned LAB tenants (e.g. the public demo) whose local principals are
   * not charged. Remote (OAuth) principals of those tenants are still checked against their plan.
   */
  constructor(options: { assignments?: Record<string, PlanId>; now?: () => Date; unmeteredTenants?: string[]; usageStore?: PlanUsageStore } = {}) {
    this.usageStore = options.usageStore;
    this.now = options.now ?? (() => new Date());
    this.unmetered = new Set(options.unmeteredTenants ?? []);
    for (const [tenantId, planId] of Object.entries(options.assignments ?? {})) this.assign(tenantId, planId);
  }

  assign(tenantId: string, planId: PlanId): void {
    if (!Object.prototype.hasOwnProperty.call(PLAN_CATALOG, planId)) throw new Error(`Unknown plan "${planId}"; expected one of ${Object.keys(PLAN_CATALOG).join(', ')}.`);
    this.assignments.set(tenantId, planId);
  }

  planFor(tenantId: string): PlanEntitlements {
    return PLAN_CATALOG[this.assignments.get(tenantId) ?? 'community'];
  }

  private month(): string {
    return this.now().toISOString().slice(0, 7);
  }

  private usedIn(tenantId: string, month: string): number {
    return this.usageStore
      ? this.usageStore.usedCostUnits(tenantId, month)
      : this.used.get(`${tenantId}:${month}`) ?? 0;
  }

  usage(tenantId: string): PlanUsage {
    const plan = this.planFor(tenantId);
    const month = this.month();
    const usedCostUnits = this.usedIn(tenantId, month);
    return {
      tenantId, planId: plan.planId, month, usedCostUnits, monthlyCostUnits: plan.monthlyCostUnits,
      remainingCostUnits: plan.monthlyCostUnits === null ? null : Math.max(0, plan.monthlyCostUnits - usedCostUnits),
    };
  }

  /** Engine hook: checks remote access and the monthly budget, and charges the action when admitted. */
  admit(request: { capabilityId: string; costUnits: number; principal: AuthPrincipal }): AdmitDecision {
    if (!Number.isSafeInteger(request.costUnits) || request.costUnits < 0) {
      return { allowed: false, code: 'FORBIDDEN', reason: 'Invalid cost units' };
    }
    const plan = this.planFor(request.principal.tenantId);
    const remote = request.principal.roles.includes(REMOTE_CLIENT_ROLE);
    if (remote && !plan.remoteMcp) {
      return { allowed: false, code: 'FORBIDDEN', reason: `Plan ${plan.name} does not include remote MCP access` };
    }
    if (!remote && this.unmetered.has(request.principal.tenantId)) return { allowed: true };
    const tenantId = request.principal.tenantId;
    const month = this.month();
    const used = this.usedIn(tenantId, month);
    if (plan.monthlyCostUnits !== null && used + request.costUnits > plan.monthlyCostUnits) {
      return {
        allowed: false,
        code: 'BUDGET_EXCEEDED',
        reason: `Monthly budget of plan ${plan.name} reached (${used}/${plan.monthlyCostUnits} units)`,
      };
    }
    if (this.usageStore) {
      try {
        this.usageStore.addCostUnits(tenantId, month, request.costUnits);
      } catch {
        // Usage that cannot be recorded is not served: fail closed.
        return { allowed: false, code: 'FORBIDDEN', reason: 'Usage could not be recorded' };
      }
    } else {
      this.used.set(`${tenantId}:${month}`, used + request.costUnits);
    }
    return { allowed: true };
  }

  integrationsAllowed(tenantId: string): boolean {
    return this.planFor(tenantId).integrations;
  }
}
