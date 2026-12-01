import crypto from 'node:crypto';
import { getDb, newId } from './db/sqlite.ts';
import { isPrivateOrReservedIp, normalizeIp } from '../intelligence/ipUtils.ts';
import { computeRetentionCutoffs } from '../intelligence/retention.ts';

export type ExternalChannelType = 'slack' | 'teams' | 'webhook' | 'email_webhook';

const SEVERITY_RANK: Record<string, number> = {
  info: 1,
  warning: 2,
  critical: 3,
};

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
]);

export function validateWebhookUrl(rawUrl: string): { valid: boolean; normalizedUrl: string; error?: string } {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { valid: false, normalizedUrl: '', error: 'Webhook URL must use http:// or https://' };
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host) {
      return { valid: false, normalizedUrl: '', error: 'Webhook URL missing hostname' };
    }
    if (
      BLOCKED_HOSTNAMES.has(host) ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localhost')
    ) {
      return { valid: false, normalizedUrl: '', error: 'Private, loopback, and metadata hostnames are blocked' };
    }
    const ipLiteral = normalizeIp(host);
    if ((ipLiteral && isPrivateOrReservedIp(ipLiteral)) || host === '0.0.0.0' || host === '::' || host === '::1') {
      return { valid: false, normalizedUrl: '', error: 'Private and loopback IP addresses are blocked' };
    }
    return { valid: true, normalizedUrl: parsed.toString() };
  } catch {
    return { valid: false, normalizedUrl: '', error: 'Invalid webhook URL format' };
  }
}

export function formatChannelPayload(
  channelType: ExternalChannelType,
  alert: {
    id: string;
    severity: string;
    title: string;
    description: string;
    triggeredAt: string;
  },
  organizationName: string
): Record<string, unknown> {
  const sevUpper = (alert.severity || 'warning').toUpperCase();
  if (channelType === 'slack') {
    return {
      text: `[PacketScope ${sevUpper}] ${alert.title} (${organizationName})`,
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `[${sevUpper}] ${alert.title}` },
        },
        {
          type: 'section',
          text: {
            type: 'mrkdwn',
            text: `*Organization:* ${organizationName}\n*Detail:* ${alert.description}\n*Triggered:* ${alert.triggeredAt}`,
          },
        },
      ],
    };
  }

  if (channelType === 'teams') {
    return {
      '@type': 'MessageCard',
      '@context': 'https://schema.org/extensions',
      themeColor: alert.severity === 'critical' ? 'DC2626' : alert.severity === 'warning' ? 'D97706' : '2563EB',
      summary: `[PacketScope ${sevUpper}] ${alert.title}`,
      sections: [
        {
          activityTitle: `[PacketScope ${sevUpper}] ${alert.title}`,
          activitySubtitle: `${organizationName} · ${alert.triggeredAt}`,
          text: alert.description,
        },
      ],
    };
  }

  if (channelType === 'email_webhook') {
    return {
      event: 'packetscope.alert.email',
      subject: `[PacketScope ${sevUpper}] ${alert.title}`,
      organization: organizationName,
      severity: alert.severity,
      title: alert.title,
      bodyText: `${alert.description}\n\nTriggered at: ${alert.triggeredAt}\nAlert ID: ${alert.id}`,
      triggeredAt: alert.triggeredAt,
      alertId: alert.id,
    };
  }

  return {
    event: 'packetscope.alert.triggered',
    organization: organizationName,
    alert,
    dispatchedAt: new Date().toISOString(),
  };
}

export function signWebhookBody(bodyJson: string, secret: string): string {
  return `sha256=${crypto.createHmac('sha256', secret).update(bodyJson).digest('hex')}`;
}

export interface AlertToDispatch {
  id: string;
  ruleId?: string | null;
  severity: string;
  title: string;
  description: string;
  triggeredAt: string;
}

export async function dispatchAlertsForOrg(
  organizationId: string,
  alerts: AlertToDispatch[],
  fetchImpl: typeof fetch = fetch
): Promise<{ sent: number; skippedCooldown: number; failed: number }> {
  if (!alerts.length) return { sent: 0, skippedCooldown: 0, failed: 0 };

  const db = getDb();
  const orgRow = db.prepare(`SELECT name FROM organizations WHERE id = ?`).get(organizationId) as { name?: string } | undefined;
  const orgName = orgRow?.name || 'PacketScope Workspace';

  const channels = db
    .prepare(
      `SELECT id, name, channel_type as channelType, endpoint_url as endpointUrl,
        signing_secret as signingSecret, min_severity as minSeverity,
        cooldown_minutes as cooldownMinutes
       FROM alert_channels
       WHERE organization_id = ? AND enabled = 1`
    )
    .all(organizationId) as Array<{
      id: string;
      name: string;
      channelType: ExternalChannelType;
      endpointUrl: string;
      signingSecret: string | null;
      minSeverity: string;
      cooldownMinutes: number;
    }>;

  if (!channels.length) return { sent: 0, skippedCooldown: 0, failed: 0 };

  const insertDelivery = db.prepare(
    `INSERT INTO alert_deliveries (id, organization_id, channel_id, alert_id, dedup_key, status, http_status, error_message, delivered_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  );
  const updateChannel = db.prepare(
    `UPDATE alert_channels SET last_dispatched_at = ?, last_status = ? WHERE id = ?`
  );

  let sent = 0;
  let skippedCooldown = 0;
  let failed = 0;

  for (const ch of channels) {
    const chMinRank = SEVERITY_RANK[ch.minSeverity] || 2;
    const validation = validateWebhookUrl(ch.endpointUrl);

    for (const alert of alerts) {
      const alertRank = SEVERITY_RANK[alert.severity] || 2;
      if (alertRank < chMinRank) continue;

      const dedupKey = `${alert.ruleId || 'manual'}:${alert.title.slice(0, 80)}`;
      const cooldownSince = new Date(Date.now() - Math.max(1, ch.cooldownMinutes) * 60_000).toISOString();
      const recentHit = db
        .prepare(
          `SELECT 1 FROM alert_deliveries
           WHERE channel_id = ? AND dedup_key = ? AND status = 'sent' AND delivered_at >= ?
           LIMIT 1`
        )
        .get(ch.id, dedupKey, cooldownSince);

      const nowIso = new Date().toISOString();
      if (recentHit) {
        insertDelivery.run(newId('dlv'), organizationId, ch.id, alert.id, dedupKey, 'skipped_cooldown', null, null, nowIso);
        skippedCooldown++;
        continue;
      }

      if (!validation.valid) {
        insertDelivery.run(
          newId('dlv'),
          organizationId,
          ch.id,
          alert.id,
          dedupKey,
          'blocked_ssrf',
          null,
          validation.error || 'Blocked URL',
          nowIso
        );
        updateChannel.run(nowIso, 'blocked_ssrf', ch.id);
        failed++;
        continue;
      }

      const payloadObj = formatChannelPayload(ch.channelType, alert, orgName);
      const bodyStr = JSON.stringify(payloadObj);
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
        'User-Agent': 'PacketScope-AlertDispatcher/1.0',
      };
      if (ch.signingSecret) {
        headers['X-PacketScope-Signature'] = signWebhookBody(bodyStr, ch.signingSecret);
      }

      try {
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3500);
        const resp = await fetchImpl(validation.normalizedUrl, {
          method: 'POST',
          headers,
          body: bodyStr,
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (resp.ok) {
          insertDelivery.run(newId('dlv'), organizationId, ch.id, alert.id, dedupKey, 'sent', resp.status, null, nowIso);
          updateChannel.run(nowIso, `sent (${resp.status})`, ch.id);
          sent++;
        } else {
          const errMsg = `HTTP ${resp.status}`;
          insertDelivery.run(newId('dlv'), organizationId, ch.id, alert.id, dedupKey, 'failed', resp.status, errMsg, nowIso);
          updateChannel.run(nowIso, errMsg, ch.id);
          failed++;
        }
      } catch (err: any) {
        const msg = err?.name === 'AbortError' ? 'Request timed out (3.5s)' : String(err?.message || 'Dispatch error').slice(0, 180);
        insertDelivery.run(newId('dlv'), organizationId, ch.id, alert.id, dedupKey, 'failed', null, msg, nowIso);
        updateChannel.run(nowIso, msg, ch.id);
        failed++;
      }
    }
  }

  return { sent, skippedCooldown, failed };
}

export function executeRetentionPruneForOrg(organizationId: string): {
  deletedPackets: number;
  deletedFlows: number;
  deletedStunEvents: number;
  deletedAuditLogs: number;
  totalDeleted: number;
  executedAt: string;
} {
  const db = getDb();
  const row = db
    .prepare(
      `SELECT packet_events_days as packetEventsDays, flows_days as flowsDays,
        stun_events_days as stunEventsDays, audit_logs_days as auditLogsDays
       FROM retention_policies WHERE organization_id = ?`
    )
    .get(organizationId) as any;

  const policy = {
    packetEventsDays: row?.packetEventsDays ?? 30,
    flowsDays: row?.flowsDays ?? 90,
    stunEventsDays: row?.stunEventsDays ?? 60,
    auditLogsDays: row?.auditLogsDays ?? 365,
  };
  const cutoffs = computeRetentionCutoffs(policy);
  const executedAt = new Date().toISOString();

  const delPkts = Number(
    db.prepare(`DELETE FROM packet_events WHERE organization_id = ? AND observed_at < ?`).run(organizationId, cutoffs.packetEventsBeforeIso).changes || 0
  );
  const delFlows = Number(
    db.prepare(`DELETE FROM network_flows WHERE organization_id = ? AND last_seen_at < ?`).run(organizationId, cutoffs.flowsBeforeIso).changes || 0
  );
  const delStun = Number(
    db.prepare(`DELETE FROM stun_turn_events WHERE organization_id = ? AND observed_at < ?`).run(organizationId, cutoffs.stunEventsBeforeIso).changes || 0
  );
  const delAudits = Number(
    db.prepare(`DELETE FROM audit_logs WHERE organization_id = ? AND created_at < ?`).run(organizationId, cutoffs.auditLogsBeforeIso).changes || 0
  );

  const totalDeleted = delPkts + delFlows + delStun + delAudits;

  db.prepare(
    `UPDATE retention_policies SET last_pruned_at = ?, last_pruned_rows = ?, updated_at = ? WHERE organization_id = ?`
  ).run(executedAt, totalDeleted, executedAt, organizationId);

  return {
    deletedPackets: delPkts,
    deletedFlows: delFlows,
    deletedStunEvents: delStun,
    deletedAuditLogs: delAudits,
    totalDeleted,
    executedAt,
  };
}

export function executeRetentionPruneAllOrgs(): number {
  const db = getDb();
  const orgs = db.prepare(`SELECT id FROM organizations`).all() as Array<{ id: string }>;
  let total = 0;
  for (const org of orgs) {
    total += executeRetentionPruneForOrg(org.id).totalDeleted;
  }
  return total;
}
