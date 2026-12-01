import { stripCidrSuffix } from './ipUtils';

export type TrafficBehaviorClass =
  | 'voice_call'
  | 'video_call'
  | 'text_chat'
  | 'nat_control'
  | 'general_signaling';

export interface FingerprintPacketSample {
  observedAt: string;
  sensorName: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  transport: string;
  protocol: string;
  packetLength: number;
  appLabel?: string | null;
  sdpMedia?: string | null;
}

export interface FlowFingerprintItem {
  flowId: string;
  sensorName: string;
  endpointA: string;
  endpointB: string;
  transport: string;
  protocol: string;
  appLabel: string;
  behavior: TrafficBehaviorClass;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  packetCount: number;
  totalBytes: number;
  avgPacketBytes: number;
  maxPacketBytes: number;
  medianIntervalMs: number;
  intervalStdDevMs: number;
  bidirectionalRatio: number;
  durationMs: number;
  reason: string;
  lastSeenAt: string;
}

export interface TrafficFingerprintSummary {
  totalAnalyzedFlows: number;
  voiceCallFlows: number;
  videoCallFlows: number;
  textChatFlows: number;
  flows: FlowFingerprintItem[];
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function stdDev(values: number[]): number {
  if (values.length < 2) return 0;
  const mean = values.reduce((a, b) => a + b, 0) / values.length;
  const variance = values.reduce((sum, v) => sum + (v - mean) ** 2, 0) / values.length;
  return Math.sqrt(variance);
}

function round1(n: number): number {
  return Number(n.toFixed(1));
}

function round2(n: number): number {
  return Number(n.toFixed(2));
}

const RTP_OR_MEDIA = new Set(['RTP', 'SRTP', 'RTCP', 'DTLS', 'ZRTP', 'WEBRTC']);
const CHAT_SIGNALING = new Set(['MQTT', 'MQTTS', 'XMPP', 'MTPROTO', 'IRC']);
const NAT_PROTOS = new Set(['STUN', 'TURN']);

export function buildTrafficFingerprints(
  packets: FingerprintPacketSample[],
  options: { minPackets?: number; maxFlows?: number } = {}
): TrafficFingerprintSummary {
  const minPackets = options.minPackets ?? 4;
  const maxFlows = options.maxFlows ?? 30;

  if (!packets || packets.length === 0) {
    return {
      totalAnalyzedFlows: 0,
      voiceCallFlows: 0,
      videoCallFlows: 0,
      textChatFlows: 0,
      flows: [],
    };
  }

  const grouped = new Map<
    string,
    {
      sensorName: string;
      endpointA: string;
      endpointB: string;
      transport: string;
      protocols: Map<string, number>;
      apps: Map<string, number>;
      sdpHints: string[];
      samples: Array<{ ts: number; observedAt: string; len: number; fromA: boolean }>;
    }
  >();

  for (const pkt of packets) {
    const ts = Date.parse(pkt.observedAt);
    if (!Number.isFinite(ts)) continue;
    const srcIp = stripCidrSuffix(pkt.srcIp || '');
    const dstIp = stripCidrSuffix(pkt.dstIp || '');
    if (!srcIp || !dstIp) continue;

    const transport = (pkt.transport || 'OTHER').toUpperCase();
    const sensorName = pkt.sensorName || 'Sensor';
    // Canonical bidirectional endpoint ordering so uplink and downlink pair into one conversation
    const aFirst = srcIp.localeCompare(dstIp) <= 0;
    const endpointA = aFirst ? srcIp : dstIp;
    const endpointB = aFirst ? dstIp : srcIp;
    const key = `${sensorName}|${endpointA}<->${endpointB}|${transport}`;

    let group = grouped.get(key);
    if (!group) {
      group = {
        sensorName,
        endpointA,
        endpointB,
        transport,
        protocols: new Map(),
        apps: new Map(),
        sdpHints: [],
        samples: [],
      };
      grouped.set(key, group);
    }

    const proto = (pkt.protocol || transport).toUpperCase();
    group.protocols.set(proto, (group.protocols.get(proto) || 0) + 1);
    const app = pkt.appLabel && pkt.appLabel !== 'Unclassified' ? pkt.appLabel : null;
    if (app) {
      group.apps.set(app, (group.apps.get(app) || 0) + 1);
    }
    if (pkt.sdpMedia) {
      group.sdpHints.push(pkt.sdpMedia.toLowerCase());
    }
    group.samples.push({
      ts,
      observedAt: pkt.observedAt,
      len: Math.max(0, Number(pkt.packetLength || 0)),
      fromA: aFirst,
    });
  }

  const items: FlowFingerprintItem[] = [];

  for (const [flowId, group] of grouped.entries()) {
    if (group.samples.length < minPackets) continue;

    group.samples.sort((a, b) => a.ts - b.ts);
    const packetCount = group.samples.length;
    const totalBytes = group.samples.reduce((sum, s) => sum + s.len, 0);
    const avgPacketBytes = round1(totalBytes / packetCount);
    const maxPacketBytes = group.samples.reduce((m, s) => Math.max(m, s.len), 0);
    const durationMs = Math.max(0, group.samples[packetCount - 1].ts - group.samples[0].ts);
    const lastSeenAt = group.samples[packetCount - 1].observedAt;

    let countA = 0;
    let countB = 0;
    const activeIntervals: number[] = [];
    for (let i = 0; i < packetCount; i++) {
      if (group.samples[i].fromA) countA++;
      else countB++;
      if (i > 0) {
        const dt = group.samples[i].ts - group.samples[i - 1].ts;
        if (dt >= 0 && dt <= 30_000) {
          activeIntervals.push(dt);
        }
      }
    }

    const bidirectionalRatio =
      Math.max(countA, countB) > 0
        ? round2(Math.min(countA, countB) / Math.max(countA, countB))
        : 0;

    const medianIntervalMs = round1(median(activeIntervals));
    const intervalStdDevMs = round1(stdDev(activeIntervals));

    // Pick dominant non-DNS protocol & app
    const dominantProto =
      Array.from(group.protocols.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] || group.transport;
    const dominantApp =
      Array.from(group.apps.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] || 'Unclassified';

    const hasMediaProto = Array.from(group.protocols.keys()).some((p) => RTP_OR_MEDIA.has(p));
    const hasChatProto = Array.from(group.protocols.keys()).some((p) => CHAT_SIGNALING.has(p));
    const hasNatOnly =
      Array.from(group.protocols.keys()).every((p) => NAT_PROTOS.has(p));
    const hasVideoSdp = group.sdpHints.some((s) => s.includes('video'));
    const hasAudioSdp = group.sdpHints.some((s) => s.includes('audio'));

    let behavior: TrafficBehaviorClass = 'general_signaling';
    let confidence: 'HIGH' | 'MEDIUM' | 'LOW' = 'LOW';
    let reason = 'General control or signaling flow';

    if (hasNatOnly) {
      behavior = 'nat_control';
      confidence = 'HIGH';
      reason = 'STUN/TURN NAT traversal negotiation';
    } else if (
      hasVideoSdp ||
      ((hasMediaProto || group.transport === 'UDP') &&
        (avgPacketBytes >= 420 || maxPacketBytes >= 850) &&
        medianIntervalMs <= 140 &&
        packetCount >= 5)
    ) {
      behavior = 'video_call';
      confidence = hasMediaProto || hasVideoSdp ? 'HIGH' : 'MEDIUM';
      reason = `High-MTU media bursts (avg ${avgPacketBytes} B, max ${maxPacketBytes} B, ${medianIntervalMs} ms cadence)`;
    } else if (
      hasAudioSdp ||
      ((hasMediaProto || group.transport === 'UDP') &&
        avgPacketBytes <= 360 &&
        medianIntervalMs > 0 &&
        medianIntervalMs <= 65 &&
        intervalStdDevMs <= 30)
    ) {
      behavior = 'voice_call';
      confidence = hasMediaProto || hasAudioSdp ? 'HIGH' : 'MEDIUM';
      reason = `Steady voice-frame pacing (${medianIntervalMs} ms ± ${intervalStdDevMs} ms, avg ${avgPacketBytes} B)`;
    } else if (
      hasChatProto ||
      (group.transport === 'TCP' &&
        avgPacketBytes <= 550 &&
        (medianIntervalMs >= 160 || intervalStdDevMs >= 90 || bidirectionalRatio >= 0.2))
    ) {
      behavior = 'text_chat';
      confidence = hasChatProto ? 'HIGH' : 'MEDIUM';
      reason = hasChatProto
        ? `${dominantProto} interactive messaging & keep-alive bursts`
        : `Interactive message burst cadence (${medianIntervalMs} ms median gap, avg ${avgPacketBytes} B)`;
    }

    items.push({
      flowId,
      sensorName: group.sensorName,
      endpointA: group.endpointA,
      endpointB: group.endpointB,
      transport: group.transport,
      protocol: dominantProto,
      appLabel: dominantApp,
      behavior,
      confidence,
      packetCount,
      totalBytes,
      avgPacketBytes,
      maxPacketBytes,
      medianIntervalMs,
      intervalStdDevMs,
      bidirectionalRatio,
      durationMs,
      reason,
      lastSeenAt,
    });
  }

  items.sort((a, b) => {
    const priority = (beh: TrafficBehaviorClass) =>
      beh === 'voice_call' || beh === 'video_call' || beh === 'text_chat' ? 0 : 1;
    const pDiff = priority(a.behavior) - priority(b.behavior);
    if (pDiff !== 0) return pDiff;
    if (b.lastSeenAt !== a.lastSeenAt) return b.lastSeenAt.localeCompare(a.lastSeenAt);
    return b.packetCount - a.packetCount;
  });

  const limited = items.slice(0, maxFlows);

  return {
    totalAnalyzedFlows: limited.length,
    voiceCallFlows: limited.filter((f) => f.behavior === 'voice_call').length,
    videoCallFlows: limited.filter((f) => f.behavior === 'video_call').length,
    textChatFlows: limited.filter((f) => f.behavior === 'text_chat').length,
    flows: limited,
  };
}
