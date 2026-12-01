import { stripCidrSuffix } from './ipUtils';
import { calculateVoipMos } from './voipMos';
import { buildVoipMosTrend } from './voipMosTrend';
import type {
  JitterStabilityStatus,
  RtpJitterAnalysisSummary,
  RtpJitterPoint,
  RtpStreamJitterReport,
} from '../types/packetscope';

import { describeRtpPayloadType, sanitizeRtpSsrc } from './rtpCodecs';

export interface RtpPacketSample {
  observedAt: string;
  sensorName: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  protocol: string;
  packetLength: number;
  rtpSeq?: number | null;
  rtpSsrc?: string | null;
  rtpPayloadType?: number | null;
}

export interface RtpJitterOptions {
  gapResetMs?: number;
  warningThresholdMs?: number;
  criticalThresholdMs?: number;
  baseLatencyMs?: number;
}

const RTP_MEDIA_PROTOCOLS = new Set(['RTP', 'SRTP', 'RTCP']);

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function round2(n: number): number {
  return Number(n.toFixed(2));
}

function classifyJitterStatus(
  avgJitterMs: number,
  maxJitterMs: number,
  warningThresholdMs: number,
  criticalThresholdMs: number
): JitterStabilityStatus {
  if (maxJitterMs >= criticalThresholdMs || avgJitterMs >= criticalThresholdMs) {
    return 'unstable';
  }
  if (maxJitterMs >= warningThresholdMs || avgJitterMs >= warningThresholdMs) {
    return 'elevated';
  }
  return 'stable';
}

export function analyzeRtpJitter(
  packets: RtpPacketSample[],
  options: RtpJitterOptions = {}
): RtpJitterAnalysisSummary {
  const gapResetMs = options.gapResetMs ?? 5000;
  const warningThresholdMs = options.warningThresholdMs ?? 30;
  const criticalThresholdMs = options.criticalThresholdMs ?? 50;
  const baseLatencyMs = options.baseLatencyMs ?? 20;

  if (!packets || packets.length === 0) {
    return {
      totalStreams: 0,
      stableStreams: 0,
      elevatedStreams: 0,
      unstableStreams: 0,
      overallAvgJitterMs: 0,
      overallPeakJitterMs: 0,
      overallAvgLossPct: 0,
      overallMosScore: 0,
      overallMosRating: null,
      instabilityEvents: 0,
      streams: [],
    };
  }

  const grouped = new Map<
    string,
    {
      sensorName: string;
      protocol: string;
      srcIp: string;
      srcPort: number;
      dstIp: string;
      dstPort: number;
      ssrc: string | null;
      payloadType: number | null;
      samples: Array<{ ts: number; observedAt: string; rtpSeq?: number | null }>;
    }
  >();

  for (const pkt of packets) {
    const proto = String(pkt.protocol || '').toUpperCase();
    if (!RTP_MEDIA_PROTOCOLS.has(proto)) continue;

    const ts = Date.parse(pkt.observedAt);
    if (!Number.isFinite(ts)) continue;

    const srcIp = stripCidrSuffix(pkt.srcIp || '');
    const dstIp = stripCidrSuffix(pkt.dstIp || '');
    const srcPort = pkt.srcPort ?? 0;
    const dstPort = pkt.dstPort ?? 0;
    const sensorName = pkt.sensorName || 'Sensor';
    const streamKey = `${sensorName}|${proto}|${srcIp}:${srcPort}->${dstIp}:${dstPort}`;
    const cleanSsrc = sanitizeRtpSsrc(pkt.rtpSsrc);
    const cleanPt =
      typeof pkt.rtpPayloadType === 'number' && Number.isInteger(pkt.rtpPayloadType)
        ? pkt.rtpPayloadType
        : null;

    let group = grouped.get(streamKey);
    if (!group) {
      group = {
        sensorName,
        protocol: proto,
        srcIp,
        srcPort,
        dstIp,
        dstPort,
        ssrc: cleanSsrc,
        payloadType: cleanPt,
        samples: [],
      };
      grouped.set(streamKey, group);
    } else {
      if (!group.ssrc && cleanSsrc) group.ssrc = cleanSsrc;
      if (group.payloadType === null && cleanPt !== null) group.payloadType = cleanPt;
    }
    group.samples.push({ ts, observedAt: pkt.observedAt, rtpSeq: pkt.rtpSeq });
  }

  const streams: RtpStreamJitterReport[] = [];

  for (const [streamKey, group] of grouped.entries()) {
    group.samples.sort((a, b) => a.ts - b.ts);
    const packetCount = group.samples.length;
    const firstSeenAt = group.samples[0].observedAt;
    const lastSeenAt = group.samples[packetCount - 1].observedAt;

    const points: RtpJitterPoint[] = [];
    const activeIntervals: number[] = [];
    const activeIntervalEvents: Array<{
      observedAt: string;
      intervalMs: number;
      jitterMs: number;
    }> = [];

    let prevIntervalMs: number | null = null;
    let smoothedJitter = 0;
    let instabilityCount = 0;
    let pointIndex = 0;

    for (let i = 1; i < packetCount; i++) {
      const intervalMs = group.samples[i].ts - group.samples[i - 1].ts;
      if (intervalMs < 0) continue;

      // Gaps exceeding gapResetMs represent silence/session boundaries rather than network jitter
      if (intervalMs > gapResetMs) {
        prevIntervalMs = null;
        continue;
      }

      activeIntervals.push(intervalMs);

      const instantJitter = prevIntervalMs !== null ? Math.abs(intervalMs - prevIntervalMs) : 0;
      activeIntervalEvents.push({
        observedAt: group.samples[i].observedAt,
        intervalMs: round2(intervalMs),
        jitterMs: round2(instantJitter),
      });

      if (prevIntervalMs !== null) {
        // RFC 3550 Section 6.4.1 exponential smoothing filter (gain 1/16)
        smoothedJitter = smoothedJitter + (instantJitter - smoothedJitter) / 16;

        if (instantJitter >= warningThresholdMs || smoothedJitter >= warningThresholdMs) {
          instabilityCount += 1;
        }

        pointIndex += 1;
        points.push({
          index: pointIndex,
          observedAt: group.samples[i].observedAt,
          intervalMs: round2(intervalMs),
          jitterMs: round2(instantJitter),
          smoothedJitterMs: round2(smoothedJitter),
        });
      }

      prevIntervalMs = intervalMs;
    }

    const avgJitterMs =
      points.length > 0
        ? round2(points.reduce((sum, p) => sum + p.jitterMs, 0) / points.length)
        : 0;
    const maxJitterMs =
      points.length > 0 ? round2(Math.max(...points.map((p) => p.jitterMs))) : 0;
    const latestJitterMs = points.length > 0 ? points[points.length - 1].smoothedJitterMs : 0;

    // Packet loss calculation: exact RTP sequence gaps if available, otherwise cadence-gap estimation
    const seqSamples = group.samples
      .map((s) => s.rtpSeq)
      .filter((seq): seq is number => typeof seq === 'number' && Number.isInteger(seq) && seq >= 0);

    let estimatedLostPackets = 0;
    let nominalPacingMs: number | null = null;
    let lossMethod: 'sequence' | 'cadence_gap' = 'cadence_gap';

    if (seqSamples.length >= 2) {
      lossMethod = 'sequence';
      for (let i = 1; i < seqSamples.length; i++) {
        const diff = (seqSamples[i] - seqSamples[i - 1] + 65536) % 65536;
        if (diff > 1 && diff < 1000) {
          estimatedLostPackets += diff - 1;
        }
      }
    } else if (activeIntervals.length >= 3) {
      const positiveIntervals = activeIntervals.filter((v) => v >= 5);
      const med = positiveIntervals.length > 0 ? median(positiveIntervals) : 0;
      if (med >= 5) {
        nominalPacingMs = round2(med);
        for (const interval of activeIntervals) {
          if (interval >= med * 1.75 && interval - med >= 15) {
            const missed = Math.max(0, Math.round(interval / med) - 1);
            estimatedLostPackets += missed;
          }
        }
      }
    }

    const totalExpectedPackets = packetCount + estimatedLostPackets;
    const packetLossPct =
      totalExpectedPackets > 0 && estimatedLostPackets > 0
        ? round2((estimatedLostPackets / totalExpectedPackets) * 100)
        : 0;

    const mos = calculateVoipMos({
      avgJitterMs,
      maxJitterMs,
      packetLossPct,
      baseLatencyMs,
    });

    const trendSamples = activeIntervalEvents.map((ev) => {
      const lostPackets =
        nominalPacingMs !== null &&
        nominalPacingMs >= 5 &&
        ev.intervalMs >= nominalPacingMs * 1.75 &&
        ev.intervalMs - nominalPacingMs >= 15
          ? Math.max(0, Math.round(ev.intervalMs / nominalPacingMs) - 1)
          : 0;
      return {
        observedAt: ev.observedAt,
        intervalMs: ev.intervalMs,
        jitterMs: ev.jitterMs,
        lostPackets,
      };
    });

    const mosTrend = buildVoipMosTrend(trendSamples, { baseLatencyMs });

    const status = classifyJitterStatus(
      avgJitterMs,
      maxJitterMs,
      warningThresholdMs,
      criticalThresholdMs
    );

    streams.push({
      streamKey,
      sensorName: group.sensorName,
      protocol: group.protocol,
      srcIp: group.srcIp,
      srcPort: group.srcPort,
      dstIp: group.dstIp,
      dstPort: group.dstPort,
      packetCount,
      avgJitterMs,
      maxJitterMs,
      latestJitterMs,
      instabilityCount,
      estimatedLostPackets,
      packetLossPct,
      nominalPacingMs,
      lossMethod,
      ssrc: group.ssrc,
      codecLabel: describeRtpPayloadType(group.payloadType),
      mosScore: mos.mosScore,
      rFactor: mos.rFactor,
      mosRating: mos.rating,
      effectiveLatencyMs: mos.effectiveLatencyMs,
      mosPattern: mosTrend.mosPattern,
      minMosScore: mosTrend.minMosScore,
      maxMosScore: mosTrend.maxMosScore,
      degradedWindows: mosTrend.degradedWindows,
      mosTimeline: mosTrend.mosTimeline,
      status,
      firstSeenAt,
      lastSeenAt,
      points,
    });
  }

  // Sort worst stability / highest peak jitter / highest packet count first so operators see unstable calls immediately
  streams.sort((a, b) => {
    if (b.maxJitterMs !== a.maxJitterMs) return b.maxJitterMs - a.maxJitterMs;
    if (a.mosScore !== b.mosScore) return a.mosScore - b.mosScore;
    return b.packetCount - a.packetCount;
  });

  const measurableStreams = streams.filter((s) => s.points.length > 0);
  const stableStreams = streams.filter((s) => s.status === 'stable').length;
  const elevatedStreams = streams.filter((s) => s.status === 'elevated').length;
  const unstableStreams = streams.filter((s) => s.status === 'unstable').length;
  const instabilityEvents = streams.reduce((sum, s) => sum + s.instabilityCount, 0);

  const overallAvgJitterMs =
    measurableStreams.length > 0
      ? round2(
          measurableStreams.reduce((sum, s) => sum + s.avgJitterMs, 0) / measurableStreams.length
        )
      : 0;
  const overallPeakJitterMs =
    measurableStreams.length > 0
      ? round2(Math.max(...measurableStreams.map((s) => s.maxJitterMs)))
      : 0;
  const overallAvgLossPct =
    streams.length > 0
      ? round2(streams.reduce((sum, s) => sum + s.packetLossPct, 0) / streams.length)
      : 0;

  const overallMos =
    streams.length > 0
      ? calculateVoipMos({
          avgJitterMs: overallAvgJitterMs,
          maxJitterMs: overallPeakJitterMs,
          packetLossPct: overallAvgLossPct,
          baseLatencyMs,
        })
      : null;

  return {
    totalStreams: streams.length,
    stableStreams,
    elevatedStreams,
    unstableStreams,
    overallAvgJitterMs,
    overallPeakJitterMs,
    overallAvgLossPct,
    overallMosScore: overallMos ? overallMos.mosScore : 0,
    overallMosRating: overallMos ? overallMos.rating : null,
    instabilityEvents,
    streams,
  };
}
