/**
 * Pure Retention Cutoff Calculator for Automated Telemetry Pruning.
 */

export interface RetentionPolicyConfig {
  packetEventsDays: number;
  flowsDays: number;
  stunEventsDays: number;
  auditLogsDays: number;
}

export interface RetentionCutoffs {
  packetEventsBeforeIso: string;
  flowsBeforeIso: string;
  stunEventsBeforeIso: string;
  auditLogsBeforeIso: string;
}

export function computeRetentionCutoffs(policy: RetentionPolicyConfig, nowMs = Date.now()): RetentionCutoffs {
  const clampDays = (d: number, min = 1, max = 3650) =>
    Math.min(max, Math.max(min, Math.round(Number.isFinite(d) ? d : 30)));

  const dayMs = 24 * 60 * 60 * 1000;
  return {
    packetEventsBeforeIso: new Date(nowMs - clampDays(policy.packetEventsDays) * dayMs).toISOString(),
    flowsBeforeIso: new Date(nowMs - clampDays(policy.flowsDays) * dayMs).toISOString(),
    stunEventsBeforeIso: new Date(nowMs - clampDays(policy.stunEventsDays) * dayMs).toISOString(),
    auditLogsBeforeIso: new Date(nowMs - clampDays(policy.auditLogsDays, 30, 3650) * dayMs).toISOString(),
  };
}
