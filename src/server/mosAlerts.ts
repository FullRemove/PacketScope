import { getDb, newId } from './db/sqlite.ts';
import { analyzeRtpJitter } from '../intelligence/rtpJitter.ts';
import { evaluateMosThresholdAlerts } from '../intelligence/voipMosAlerts.ts';
import { broadcastToOrganization } from './ws.ts';
import { dispatchAlertsForOrg, type AlertToDispatch } from './alertDispatcher.ts';

export function evaluateAndPersistMosAlertsForOrg(
  organizationId: string,
  preferredSensorId?: string | null
): number {
  const db = getDb();

  const mosRules = db
    .prepare(
      `SELECT id, name, rule_type as ruleType, threshold, window_minutes as windowMinutes, severity, enabled
       FROM alert_rules
       WHERE organization_id = ? AND rule_type = 'voip_mos_below' AND enabled = 1`
    )
    .all(organizationId) as any[];

  if (mosRules.length === 0) return 0;

  const rtpPackets = db
    .prepare(
      `SELECT p.observed_at as observedAt, s.name as sensorName,
        p.src_ip as srcIp, p.src_port as srcPort,
        p.dst_ip as dstIp, p.dst_port as dstPort,
        p.protocol, p.packet_length as packetLength
       FROM packet_events p
       JOIN sensors s ON p.sensor_id = s.id
       WHERE p.organization_id = ? AND UPPER(p.protocol) IN ('RTP', 'SRTP', 'RTCP')
       ORDER BY p.observed_at DESC
       LIMIT 600`
    )
    .all(organizationId) as any[];

  if (rtpPackets.length < 3) return 0;

  const jitterSummary = analyzeRtpJitter(rtpPackets);
  if (jitterSummary.streams.length === 0) return 0;

  const existingAlerts = db
    .prepare(
      `SELECT rule_id as ruleId, description, status, triggered_at as triggeredAt
       FROM alerts
       WHERE organization_id = ? AND rule_id IS NOT NULL
       ORDER BY triggered_at DESC
       LIMIT 200`
    )
    .all(organizationId) as any[];

  const alertsToInsert = evaluateMosThresholdAlerts(
    jitterSummary.streams,
    mosRules,
    existingAlerts
  );

  if (alertsToInsert.length === 0) return 0;

  const sensorRows = db
    .prepare(`SELECT id, name FROM sensors WHERE organization_id = ?`)
    .all(organizationId) as Array<{ id: string; name: string }>;
  const sensorIdByName = new Map(sensorRows.map((s) => [s.name, s.id]));

  const now = new Date().toISOString();
  const insertAlert = db.prepare(
    `INSERT INTO alerts (id, organization_id, rule_id, sensor_id, severity, title, description, status, triggered_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)`
  );

  const createdAlerts: AlertToDispatch[] = [];
  for (const alrt of alertsToInsert) {
    const resolvedSensorId =
      sensorIdByName.get(alrt.sensorName) || preferredSensorId || null;
    const alertId = newId('alrt');
    insertAlert.run(
      alertId,
      organizationId,
      alrt.ruleId,
      resolvedSensorId,
      alrt.severity,
      alrt.title,
      alrt.description,
      now
    );
    createdAlerts.push({
      id: alertId,
      ruleId: alrt.ruleId,
      severity: alrt.severity,
      title: alrt.title,
      description: alrt.description,
      triggeredAt: now,
    });
  }

  broadcastToOrganization(organizationId, 'alerts:updated', {
    triggered: alertsToInsert.length,
  });
  void dispatchAlertsForOrg(organizationId, createdAlerts);

  return alertsToInsert.length;
}
