import type { MinuteVolumePoint } from '../types/packetscope';

export interface MinuteBucketRow {
  minuteBucket: string; // YYYY-MM-DDTHH:MM
  packets: number;
  bytes: number;
}

/**
 * Generates a dense 60-minute time series ending at `nowMs`, filling missing minutes with 0.
 * Minute buckets are UTC 'YYYY-MM-DDTHH:MM' strings matching SQLite `substr(observed_at, 1, 16)`.
 */
export function buildLast60MinutesVolumeSeries(
  rows: MinuteBucketRow[],
  nowMs: number = Date.now()
): MinuteVolumePoint[] {
  const map = new Map<string, { packets: number; bytes: number }>();
  for (const row of rows) {
    if (!row || typeof row.minuteBucket !== 'string') continue;
    const key = row.minuteBucket.slice(0, 16);
    const prev = map.get(key) || { packets: 0, bytes: 0 };
    map.set(key, {
      packets: prev.packets + (Number(row.packets) || 0),
      bytes: prev.bytes + (Number(row.bytes) || 0),
    });
  }

  const endMinuteMs = Math.floor(nowMs / 60_000) * 60_000;
  const result: MinuteVolumePoint[] = [];

  for (let i = 59; i >= 0; i--) {
    const ts = endMinuteMs - i * 60_000;
    const iso = new Date(ts).toISOString();
    const minuteKey = iso.slice(0, 16); // YYYY-MM-DDTHH:MM
    const entry = map.get(minuteKey);
    result.push({
      bucket: `${minuteKey}:00.000Z`,
      label: minuteKey.slice(11, 16), // HH:MM
      packets: entry?.packets ?? 0,
      bytes: entry?.bytes ?? 0,
    });
  }

  return result;
}

/**
 * Merges incoming real-time WebSocket packet events into an existing 60-minute series
 * so traffic spikes render immediately on the Recharts line chart.
 */
export function mergeRealtimePacketsInto60mSeries(
  series: MinuteVolumePoint[],
  packets: Array<{ observedAt: string; packetLength: number }>,
  nowMs: number = Date.now()
): MinuteVolumePoint[] {
  const baseRows: MinuteBucketRow[] = series.map((pt) => ({
    minuteBucket: pt.bucket.slice(0, 16),
    packets: pt.packets,
    bytes: pt.bytes,
  }));

  for (const pkt of packets) {
    const parsedMs = Date.parse(pkt.observedAt);
    const key = new Date(Number.isNaN(parsedMs) ? nowMs : parsedMs).toISOString().slice(0, 16);
    const existing = baseRows.find((r) => r.minuteBucket === key);
    if (existing) {
      existing.packets += 1;
      existing.bytes += Number(pkt.packetLength) || 0;
    } else {
      baseRows.push({
        minuteBucket: key,
        packets: 1,
        bytes: Number(pkt.packetLength) || 0,
      });
    }
  }

  return buildLast60MinutesVolumeSeries(baseRows, nowMs);
}
