import { stripCidrSuffix } from './ipUtils';
import type {
  LatencyCellSeverity,
  VoipLatencyHeatmapBucket,
  VoipLatencyHeatmapCell,
  VoipLatencyHeatmapRow,
  VoipLatencyHeatmapSummary,
} from '../types/packetscope';

export interface VoipArrivalPacket {
  observedAt: string;
  srcIp: string;
  dstIp: string;
  protocol: string;
}

export interface VoipHeatmapOptions {
  bucketCount?: number;
  maxRows?: number;
  gapResetMs?: number;
}

const VOIP_HEATMAP_PROTOCOLS = new Set([
  'RTP',
  'SRTP',
  'RTCP',
  'SIP',
  'SIP/TLS',
  'SDP',
  'H.323',
  'STUN',
  'TURN',
  'DTLS',
  'DTLSV1.2',
  'DTLSV1.3',
]);

function round2(n: number): number {
  return Number(n.toFixed(2));
}

export function classifyLatencySeverity(maxIntervalMs: number): LatencyCellSeverity {
  if (maxIntervalMs >= 100) return 'bottleneck';
  if (maxIntervalMs >= 65) return 'elevated';
  if (maxIntervalMs >= 35) return 'moderate';
  return 'nominal';
}

export function buildVoipLatencyHeatmap(
  packets: VoipArrivalPacket[],
  options: VoipHeatmapOptions = {}
): VoipLatencyHeatmapSummary {
  const bucketCount = Math.max(4, Math.min(24, options.bucketCount ?? 12));
  const maxRows = Math.max(2, Math.min(16, options.maxRows ?? 8));
  const gapResetMs = options.gapResetMs ?? 5000;

  if (!packets || packets.length === 0) {
    return {
      totalEndpoints: 0,
      correlatedSpikes: 0,
      peakDelayMs: 0,
      bottleneckEndpoint: null,
      windowStartAt: null,
      windowEndAt: null,
      buckets: [],
      rows: [],
    };
  }

  const grouped = new Map<
    string,
    {
      protocol: string;
      srcIp: string;
      dstIp: string;
      timestamps: Array<{ ts: number; observedAt: string }>;
    }
  >();

  for (const pkt of packets) {
    const proto = String(pkt.protocol || '').toUpperCase();
    if (!VOIP_HEATMAP_PROTOCOLS.has(proto)) continue;

    const ts = Date.parse(pkt.observedAt);
    if (!Number.isFinite(ts)) continue;

    const srcIp = stripCidrSuffix(pkt.srcIp || '');
    const dstIp = stripCidrSuffix(pkt.dstIp || '');
    if (!srcIp || !dstIp) continue;

    const endpointKey = `${proto}|${srcIp}->${dstIp}`;
    let group = grouped.get(endpointKey);
    if (!group) {
      group = { protocol: proto, srcIp, dstIp, timestamps: [] };
      grouped.set(endpointKey, group);
    }
    group.timestamps.push({ ts, observedAt: pkt.observedAt });
  }

  // Extract valid intra-session arrival intervals per endpoint pair
  const endpointSamples = new Map<
    string,
    {
      protocol: string;
      srcIp: string;
      dstIp: string;
      packetCount: number;
      intervals: Array<{ ts: number; intervalMs: number }>;
    }
  >();

  let minTs = Infinity;
  let maxTs = -Infinity;

  for (const [endpointKey, group] of grouped.entries()) {
    group.timestamps.sort((a, b) => a.ts - b.ts);
    const intervals: Array<{ ts: number; intervalMs: number }> = [];

    for (let i = 1; i < group.timestamps.length; i++) {
      const intervalMs = group.timestamps[i].ts - group.timestamps[i - 1].ts;
      if (intervalMs < 0 || intervalMs > gapResetMs) continue;
      intervals.push({ ts: group.timestamps[i].ts, intervalMs });
      if (group.timestamps[i].ts < minTs) minTs = group.timestamps[i].ts;
      if (group.timestamps[i].ts > maxTs) maxTs = group.timestamps[i].ts;
    }

    if (intervals.length > 0) {
      endpointSamples.set(endpointKey, {
        protocol: group.protocol,
        srcIp: group.srcIp,
        dstIp: group.dstIp,
        packetCount: group.timestamps.length,
        intervals,
      });
    }
  }

  if (endpointSamples.size === 0 || !Number.isFinite(minTs) || !Number.isFinite(maxTs)) {
    return {
      totalEndpoints: 0,
      correlatedSpikes: 0,
      peakDelayMs: 0,
      bottleneckEndpoint: null,
      windowStartAt: null,
      windowEndAt: null,
      buckets: [],
      rows: [],
    };
  }

  const spanMs = Math.max(bucketCount, maxTs - minTs);
  const bucketWidthMs = spanMs / bucketCount;

  const buckets: VoipLatencyHeatmapBucket[] = Array.from({ length: bucketCount }, (_, idx) => {
    const startTs = Math.round(minTs + idx * bucketWidthMs);
    const endTs = Math.round(minTs + (idx + 1) * bucketWidthMs);
    const startIso = new Date(startTs).toISOString();
    const endIso = new Date(endTs).toISOString();
    return {
      index: idx,
      startAt: startIso,
      endAt: endIso,
      label: startIso.slice(11, 19),
      concurrentElevatedCount: 0,
    };
  });

  const allRows: VoipLatencyHeatmapRow[] = [];

  for (const [endpointKey, data] of endpointSamples.entries()) {
    const bucketAccum = Array.from({ length: bucketCount }, () => ({
      sum: 0,
      max: 0,
      count: 0,
    }));

    let totalSum = 0;
    let peakIntervalMs = 0;

    for (const sample of data.intervals) {
      const rawIdx = Math.floor(((sample.ts - minTs) / spanMs) * bucketCount);
      const bIdx = Math.max(0, Math.min(bucketCount - 1, rawIdx));
      const acc = bucketAccum[bIdx];
      acc.sum += sample.intervalMs;
      acc.count += 1;
      if (sample.intervalMs > acc.max) acc.max = sample.intervalMs;

      totalSum += sample.intervalMs;
      if (sample.intervalMs > peakIntervalMs) peakIntervalMs = sample.intervalMs;
    }

    const cells: VoipLatencyHeatmapCell[] = bucketAccum.map((acc, idx) => {
      if (acc.count === 0) {
        return {
          bucketIndex: idx,
          sampleCount: 0,
          avgIntervalMs: 0,
          maxIntervalMs: 0,
          severity: 'none',
        };
      }
      const avg = round2(acc.sum / acc.count);
      const max = round2(acc.max);
      return {
        bucketIndex: idx,
        sampleCount: acc.count,
        avgIntervalMs: avg,
        maxIntervalMs: max,
        severity: classifyLatencySeverity(max),
      };
    });

    allRows.push({
      endpointKey,
      protocol: data.protocol,
      srcIp: data.srcIp,
      dstIp: data.dstIp,
      packetCount: data.packetCount,
      avgIntervalMs: round2(totalSum / data.intervals.length),
      peakIntervalMs: round2(peakIntervalMs),
      cells,
    });
  }

  // Rank endpoints by peak arrival delay descending so bottlenecked paths surface at top
  allRows.sort((a, b) => {
    if (b.peakIntervalMs !== a.peakIntervalMs) return b.peakIntervalMs - a.peakIntervalMs;
    if (b.avgIntervalMs !== a.avgIntervalMs) return b.avgIntervalMs - a.avgIntervalMs;
    return b.packetCount - a.packetCount;
  });

  const rows = allRows.slice(0, maxRows);

  // Count how many endpoints suffered elevated/bottleneck latency in the same bucket
  let correlatedSpikes = 0;
  for (let b = 0; b < bucketCount; b++) {
    let elevatedInBucket = 0;
    for (const row of rows) {
      const sev = row.cells[b]?.severity;
      if (sev === 'elevated' || sev === 'bottleneck') {
        elevatedInBucket += 1;
      }
    }
    buckets[b].concurrentElevatedCount = elevatedInBucket;
    if (elevatedInBucket >= 2) {
      correlatedSpikes += 1;
    }
  }

  const topRow = rows[0] || null;
  const peakDelayMs = topRow ? topRow.peakIntervalMs : 0;
  const bottleneckEndpoint =
    topRow && topRow.peakIntervalMs >= 35
      ? `${topRow.protocol} · ${topRow.srcIp} → ${topRow.dstIp}`
      : null;

  return {
    totalEndpoints: allRows.length,
    correlatedSpikes,
    peakDelayMs,
    bottleneckEndpoint,
    windowStartAt: new Date(minTs).toISOString(),
    windowEndAt: new Date(maxTs).toISOString(),
    buckets,
    rows,
  };
}
