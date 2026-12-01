import type { RtpStreamJitterReport } from '../types/packetscope';

export interface MosAlertRuleConfig {
  id: string;
  name: string;
  ruleType: string;
  threshold: number;
  windowMinutes: number;
  severity: 'info' | 'warning' | 'critical';
  enabled: boolean | number;
}

export interface ExistingMosAlertRef {
  ruleId: string | null;
  description: string;
  status: string;
  triggeredAt: string;
}

export interface TriggeredMosAlert {
  ruleId: string;
  sensorName: string;
  streamKey: string;
  severity: 'info' | 'warning' | 'critical';
  title: string;
  description: string;
}

export function evaluateMosThresholdAlerts(
  streams: RtpStreamJitterReport[],
  rules: MosAlertRuleConfig[],
  existingAlerts: ExistingMosAlertRef[],
  nowMs: number = Date.now()
): TriggeredMosAlert[] {
  if (!streams || streams.length === 0 || !rules || rules.length === 0) {
    return [];
  }

  const activeMosRules = rules.filter(
    (r) =>
      r.ruleType === 'voip_mos_below' &&
      Boolean(r.enabled) &&
      Number.isFinite(r.threshold) &&
      r.threshold >= 1 &&
      r.threshold <= 4.5
  );

  if (activeMosRules.length === 0) {
    return [];
  }

  const triggered: TriggeredMosAlert[] = [];

  for (const rule of activeMosRules) {
    const windowMs = Math.max(1, rule.windowMinutes || 5) * 60_000;

    for (const stream of streams) {
      // Require measurable inter-arrival jitter samples (>= 3 intra-talkspurt packets)
      if (!stream.points || stream.points.length === 0) continue;
      if (stream.mosScore >= rule.threshold) continue;

      const endpointSignature = `${stream.srcIp}:${stream.srcPort} → ${stream.dstIp}:${stream.dstPort}`;

      const alreadyAlerted = existingAlerts.some((a) => {
        if (a.ruleId !== rule.id) return false;
        if (!a.description.includes(endpointSignature)) return false;
        if (a.status === 'open') return true;
        const triggeredTs = Date.parse(a.triggeredAt);
        return Number.isFinite(triggeredTs) && nowMs - triggeredTs <= windowMs;
      });

      if (alreadyAlerted) continue;

      triggered.push({
        ruleId: rule.id,
        sensorName: stream.sensorName,
        streamKey: stream.streamKey,
        severity: rule.severity,
        title: `VoIP MOS dropped below ${rule.threshold.toFixed(2)} on ${endpointSignature}`,
        description: `${rule.name}: Observed ${stream.protocol} stream ${endpointSignature} (${stream.sensorName}) MOS ${stream.mosScore.toFixed(2)} [${stream.mosRating}, R-Factor ${stream.rFactor.toFixed(1)}, avg jitter ${stream.avgJitterMs.toFixed(1)} ms, loss ${stream.packetLossPct.toFixed(2)}%] fell below threshold ${rule.threshold.toFixed(2)}.`,
      });
    }
  }

  return triggered;
}
