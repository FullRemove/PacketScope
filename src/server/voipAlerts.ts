import { getDb, newId } from './db/sqlite.ts';
import { evaluateVoipPolicyAlerts } from '../intelligence/voipSecurityAlerts.ts';
import { broadcastToOrganization } from './ws.ts';
import { dispatchAlertsForOrg, type AlertToDispatch } from './alertDispatcher.ts';

export function evaluateAndPersistVoipPolicyAlertsForOrg(
  organizationId: string,
  preferredSensorId?: string | null
): number {
  const db = getDb();

  const rules = db
    .prepare(
      `SELECT id, name, rule_type as ruleType, threshold, window_minutes as windowMinutes, severity, enabled
       FROM alert_rules
       WHERE organization_id = ?
         AND rule_type IN ('sip_failure_spike', 'sip_registration_burst', 'voip_one_way_media')
         AND enabled = 1`
    )
    .all(organizationId) as any[];

  if (rules.length === 0) return 0;

  const maxWindowMinutes = Math.max(
    5,
    ...rules.map((r) => Number(r.windowMinutes || 5))
  );
  const cutoffIso = new Date(Date.now() - maxWindowMinutes * 60_000).toISOString();

  const voipPackets = db
    .prepare(
      `SELECT p.observed_at as observedAt, s.name as sensorName,
        p.src_ip as srcIp, p.src_port as srcPort,
        p.dst_ip as dstIp, p.dst_port as dstPort,
        p.transport, p.protocol, p.packet_length as packetLength,
        p.app_label as appLabel, p.sdp_media as sdpMedia,
        p.sip_call_id_hash as sipCallIdHash,
        p.rtp_seq as rtpSeq, p.rtp_ssrc as rtpSsrc, p.rtp_payload_type as rtpPayloadType,
        (SELECT pd.evidence FROM protocol_detections pd WHERE pd.packet_event_id = p.id LIMIT 1) as protocolEvidence,
        (SELECT st.message_type FROM stun_turn_events st WHERE st.packet_event_id = p.id LIMIT 1) as stunMessageType
       FROM packet_events p
       JOIN sensors s ON p.sensor_id = s.id
       WHERE p.organization_id = ?
         AND p.observed_at >= ?
         AND UPPER(p.protocol) IN ('SIP', 'SIP/TLS', 'SIPS', 'H.323', 'H323', 'MGCP', 'SDP', 'SCCP', 'IAX2', 'RTP', 'SRTP', 'RTCP', 'STUN', 'TURN')
       ORDER BY p.observed_at DESC
       LIMIT 1500`
    )
    .all(organizationId, cutoffIso) as any[];

  if (voipPackets.length === 0) return 0;

  const existingAlerts = db
    .prepare(
      `SELECT rule_id as ruleId, description, status, triggered_at as triggeredAt
       FROM alerts
       WHERE organization_id = ? AND rule_id IS NOT NULL
       ORDER BY triggered_at DESC
       LIMIT 250`
    )
    .all(organizationId) as any[];

  const alertsToInsert = evaluateVoipPolicyAlerts(voipPackets, rules, existingAlerts);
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
    const resolvedSensorId = sensorIdByName.get(alrt.sensorName) || preferredSensorId || null;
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
