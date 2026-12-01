import { buildCallDetailRecords, type CdrPacketSample } from './callDetailRecords';
import { stripCidrSuffix } from './ipUtils';

export type VoipPolicyRuleType =
  | 'sip_failure_spike'
  | 'sip_registration_burst'
  | 'voip_one_way_media';

export interface VoipPolicyRuleInput {
  id: string;
  name: string;
  ruleType: string;
  threshold: number;
  windowMinutes: number;
  severity: 'info' | 'warning' | 'critical';
  enabled: boolean | number;
}

export interface ExistingAlertInput {
  ruleId: string | null;
  description: string;
  status: string;
  triggeredAt?: string;
}

export interface VoipPolicyAlertCandidate {
  ruleId: string;
  ruleType: VoipPolicyRuleType;
  sensorName: string;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  description: string;
}

function extractSipSignal(evidence?: string | null): { method: string | null; status: number | null } {
  if (!evidence) return { method: null, status: null };
  const methodMatch = evidence.match(/\bmethod\s+([A-Z]+)\b/i);
  const statusMatch = evidence.match(/\bstatus\s+(\d{3})\b/i);
  return {
    method: methodMatch ? methodMatch[1].toUpperCase() : null,
    status: statusMatch ? Number(statusMatch[1]) : null,
  };
}

export function evaluateVoipPolicyAlerts(
  voipPackets: CdrPacketSample[],
  rules: VoipPolicyRuleInput[],
  existingAlerts: ExistingAlertInput[],
  nowMs = Date.now()
): VoipPolicyAlertCandidate[] {
  const activeRules = rules.filter(
    (r) =>
      Boolean(r.enabled) &&
      (r.ruleType === 'sip_failure_spike' ||
        r.ruleType === 'sip_registration_burst' ||
        r.ruleType === 'voip_one_way_media')
  );

  if (activeRules.length === 0 || voipPackets.length === 0) return [];

  const openKeys = new Set(
    existingAlerts
      .filter((a) => a.status !== 'resolved' && a.ruleId)
      .map((a) => `${a.ruleId}|${a.description}`)
  );

  const candidates: VoipPolicyAlertCandidate[] = [];

  for (const rule of activeRules) {
    const windowMinutes = Math.max(1, Number(rule.windowMinutes || 5));
    const cutoffMs = nowMs - windowMinutes * 60_000;
    const threshold = Math.max(1, Math.round(Number(rule.threshold || 1)));

    const windowPackets = voipPackets.filter((p) => {
      const ts = Date.parse(p.observedAt);
      return Number.isFinite(ts) && ts >= cutoffMs;
    });

    if (windowPackets.length === 0) continue;

    if (rule.ruleType === 'sip_failure_spike') {
      const failures = windowPackets.filter((p) => {
        const proto = String(p.protocol || '').toUpperCase();
        if (!proto.startsWith('SIP')) return false;
        const sig = extractSipSignal(p.protocolEvidence);
        return sig.status !== null && sig.status >= 400;
      });

      if (failures.length >= threshold) {
        // Group by source/responder IP to highlight primary offending endpoint
        const byEndpoint = new Map<string, { count: number; codes: Set<number>; sensor: string }>();
        for (const f of failures) {
          const ep = stripCidrSuffix(f.srcIp) || 'unknown';
          const sig = extractSipSignal(f.protocolEvidence);
          const entry = byEndpoint.get(ep) || {
            count: 0,
            codes: new Set<number>(),
            sensor: f.sensorName || 'Sensor',
          };
          entry.count++;
          if (sig.status !== null) entry.codes.add(sig.status);
          byEndpoint.set(ep, entry);
        }

        const top = Array.from(byEndpoint.entries()).sort((a, b) => b[1].count - a[1].count)[0];
        const codeList = top ? Array.from(top[1].codes).sort().join(', ') : '4xx/5xx';
        const sensorName = top?.[1].sensor || failures[0].sensorName || 'Sensor';
        const description = `Detected ${failures.length} SIP failure response(s) [${codeList}] on ${sensorName} (top source ${top?.[0] || 'unknown'}, window ${windowMinutes}m, threshold ${threshold}).`;
        const dedupKey = `${rule.id}|${description}`;

        if (!openKeys.has(dedupKey)) {
          openKeys.add(dedupKey);
          candidates.push({
            ruleId: rule.id,
            ruleType: 'sip_failure_spike',
            sensorName,
            severity: rule.severity,
            title: `SIP failure / auth-reject spike (${failures.length} errors)`,
            description,
          });
        }
      }
    } else if (rule.ruleType === 'sip_registration_burst') {
      const regs = windowPackets.filter((p) => {
        const proto = String(p.protocol || '').toUpperCase();
        if (!proto.startsWith('SIP')) return false;
        return extractSipSignal(p.protocolEvidence).method === 'REGISTER';
      });

      if (regs.length >= threshold) {
        const bySrc = new Map<string, { count: number; sensor: string }>();
        for (const r of regs) {
          const src = stripCidrSuffix(r.srcIp) || 'unknown';
          const cur = bySrc.get(src) || { count: 0, sensor: r.sensorName || 'Sensor' };
          cur.count++;
          bySrc.set(src, cur);
        }
        const top = Array.from(bySrc.entries()).sort((a, b) => b[1].count - a[1].count)[0];
        const sensorName = top?.[1].sensor || regs[0].sensorName || 'Sensor';
        const description = `Observed ${regs.length} SIP REGISTER attempts from ${top?.[0] || 'unknown'} on ${sensorName} within ${windowMinutes}m (threshold ${threshold}).`;
        const dedupKey = `${rule.id}|${description}`;

        if (!openKeys.has(dedupKey)) {
          openKeys.add(dedupKey);
          candidates.push({
            ruleId: rule.id,
            ruleType: 'sip_registration_burst',
            sensorName,
            severity: rule.severity,
            title: `SIP registration burst detected (${regs.length} REGISTER)`,
            description,
          });
        }
      }
    } else if (rule.ruleType === 'voip_one_way_media') {
      const cdr = buildCallDetailRecords(windowPackets);
      const oneWayCalls = cdr.records.filter((r) => r.disposition === 'one_way_media');

      if (oneWayCalls.length >= threshold) {
        const sample = oneWayCalls[0];
        const description = `Detected ${oneWayCalls.length} VoIP call(s) with one-way media (${sample.initiatorIp} -> ${sample.responderIp} via ${sample.mediaProtocol}, ${sample.mediaPackets} media pkts, window ${windowMinutes}m).`;
        const dedupKey = `${rule.id}|${description}`;

        if (!openKeys.has(dedupKey)) {
          openKeys.add(dedupKey);
          candidates.push({
            ruleId: rule.id,
            ruleType: 'voip_one_way_media',
            sensorName: sample.sensorName,
            severity: rule.severity,
            title: `VoIP one-way media detected (${oneWayCalls.length} session${oneWayCalls.length > 1 ? 's' : ''})`,
            description,
          });
        }
      }
    }
  }

  return candidates;
}
