import { getDb, newId } from './db/sqlite.ts';
import {
  analyzeMetadataAnomalies,
  type MetadataAnomalyReport,
} from '../intelligence/anomalyDetector.ts';
import { isPrivateOrReservedIp, stripCidrSuffix } from '../intelligence/ipUtils.ts';
import { ipIntelDbAdapter } from './ingestion.ts';
import { broadcastToOrganization } from './ws.ts';
import { dispatchAlertsForOrg, type AlertToDispatch } from './alertDispatcher.ts';

export function buildMetadataAnomalyReportForOrg(
  organizationId: string,
  windowMinutes = 60
): MetadataAnomalyReport {
  const db = getDb();
  const sinceIso = new Date(Date.now() - Math.max(5, windowMinutes) * 60_000).toISOString();

  const packets = db
    .prepare(
      `SELECT p.observed_at as observedAt, p.src_ip as srcIp, p.dst_ip as dstIp,
        p.src_port as srcPort, p.dst_port as dstPort, p.transport, p.protocol,
        p.dns_query as dnsQuery, p.packet_length as packetLength,
        p.sensor_id as sensorId, s.name as sensorName
       FROM packet_events p
       JOIN sensors s ON p.sensor_id = s.id
       WHERE p.organization_id = ? AND p.observed_at >= ?
       ORDER BY p.observed_at DESC
       LIMIT 2500`
    )
    .all(organizationId, sinceIso) as any[];

  const ipIntelMap = new Map<string, any>();
  for (const pkt of packets) {
    const dst = stripCidrSuffix(pkt.dstIp);
    if (dst && !isPrivateOrReservedIp(dst) && !ipIntelMap.has(dst)) {
      ipIntelMap.set(dst, ipIntelDbAdapter.getCachedIpIntel(dst));
    }
  }

  return analyzeMetadataAnomalies(packets, ipIntelMap);
}

export function evaluateAndPersistAnomalyAlertsForOrg(
  organizationId: string,
  preferredSensorId?: string | null
): number {
  const db = getDb();
  const rules = db
    .prepare(
      `SELECT id, name, rule_type as ruleType, threshold, window_minutes as windowMinutes, severity, enabled
       FROM alert_rules
       WHERE organization_id = ?
         AND rule_type IN ('port_scan_sweep', 'c2_beaconing', 'dns_high_entropy', 'unusual_asn_shift')
         AND enabled = 1`
    )
    .all(organizationId) as Array<{
      id: string;
      name: string;
      ruleType: string;
      threshold: number;
      windowMinutes: number;
      severity: string;
    }>;

  if (rules.length === 0) return 0;

  const maxWindow = Math.max(15, ...rules.map((r) => Number(r.windowMinutes || 60)));
  const report = buildMetadataAnomalyReportForOrg(organizationId, maxWindow);

  const recentOpenAlerts = db
    .prepare(
      `SELECT rule_id as ruleId, description, status, triggered_at as triggeredAt
       FROM alerts
       WHERE organization_id = ? AND rule_id IS NOT NULL AND status != 'resolved'
       ORDER BY triggered_at DESC
       LIMIT 200`
    )
    .all(organizationId) as Array<{ ruleId: string; description: string }>;

  const alreadyOpen = (ruleId: string, marker: string) =>
    recentOpenAlerts.some((a) => a.ruleId === ruleId && a.description.includes(marker));

  const now = new Date().toISOString();
  const insertAlert = db.prepare(
    `INSERT INTO alerts (id, organization_id, rule_id, sensor_id, severity, title, description, status, triggered_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)`
  );

  const createdAlerts: AlertToDispatch[] = [];

  for (const rule of rules) {
    if (rule.ruleType === 'port_scan_sweep') {
      for (const finding of report.portScans) {
        if (finding.distinctPorts < rule.threshold) continue;
        const marker = `${finding.srcIp} -> ${finding.dstIp}`;
        if (alreadyOpen(rule.id, marker)) continue;
        const id = newId('alrt');
        const title = `Port Scan Sweep Detected (${finding.srcIp})`;
        const description = `${marker} contacted ${finding.distinctPorts} distinct destination ports (${finding.packetCount} packets; sample ports: ${finding.samplePorts.slice(0, 6).join(', ')}).`;
        insertAlert.run(id, organizationId, rule.id, preferredSensorId || null, rule.severity, title, description, now);
        createdAlerts.push({ id, ruleId: rule.id, severity: rule.severity, title, description, triggeredAt: now });
      }
    } else if (rule.ruleType === 'c2_beaconing') {
      for (const finding of report.beaconing) {
        if (finding.beaconCount < rule.threshold) continue;
        const marker = `${finding.srcIp} -> ${finding.dstIp}`;
        if (alreadyOpen(rule.id, marker)) continue;
        const id = newId('alrt');
        const title = `Periodic Beaconing Candidate (${finding.dstIp})`;
        const description = `${marker}:${finding.dstPort ?? '*'} exhibited ${finding.beaconCount} periodic callbacks (~${finding.meanIntervalSec}s cadence, ${finding.regularityPct}% regularity).`;
        insertAlert.run(id, organizationId, rule.id, preferredSensorId || null, rule.severity, title, description, now);
        createdAlerts.push({ id, ruleId: rule.id, severity: rule.severity, title, description, triggeredAt: now });
      }
    } else if (rule.ruleType === 'dns_high_entropy') {
      const minEntropy = rule.threshold >= 10 ? rule.threshold / 10 : Math.max(3.2, rule.threshold);
      for (const finding of report.highEntropyDns) {
        if (finding.entropyBits < minEntropy) continue;
        const marker = finding.domain;
        if (alreadyOpen(rule.id, marker)) continue;
        const id = newId('alrt');
        const title = `High-Entropy DNS Query (${finding.srcIp})`;
        const description = `Host ${finding.srcIp} queried high-entropy domain ${marker} (${finding.entropyBits} bits, length ${finding.queryLength}, ${finding.queryCount}x).`;
        insertAlert.run(id, organizationId, rule.id, preferredSensorId || null, rule.severity, title, description, now);
        createdAlerts.push({ id, ruleId: rule.id, severity: rule.severity, title, description, triggeredAt: now });
      }
    } else if (rule.ruleType === 'unusual_asn_shift') {
      for (const finding of report.unusualAsns) {
        if (finding.packetCount < rule.threshold) continue;
        const marker = finding.dstIp;
        if (alreadyOpen(rule.id, marker)) continue;
        const id = newId('alrt');
        const title = `Unusual Outbound Country / ASN (${finding.countryCode || 'Unknown'})`;
        const description = `External endpoint ${finding.dstIp} (${finding.asn || 'Unknown ASN'} · ${finding.orgName || 'Unknown Org'} · ${finding.countryName || finding.countryCode || 'Unknown'}) observed ${finding.packetCount} packet(s).`;
        insertAlert.run(id, organizationId, rule.id, preferredSensorId || null, rule.severity, title, description, now);
        createdAlerts.push({ id, ruleId: rule.id, severity: rule.severity, title, description, triggeredAt: now });
      }
    }
  }

  if (createdAlerts.length > 0) {
    broadcastToOrganization(organizationId, 'alerts:updated', { triggered: createdAlerts.length });
    void dispatchAlertsForOrg(organizationId, createdAlerts);
  }

  return createdAlerts.length;
}
