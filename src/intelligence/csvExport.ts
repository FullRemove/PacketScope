import type { TrafficEventItem } from '../types/packetscope';

function stripCidrLocal(ip: string | null | undefined): string {
  if (!ip) return '';
  const idx = ip.indexOf('/');
  return idx === -1 ? ip : ip.slice(0, idx);
}

function escapeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? '' : String(value);
  return `"${raw.replace(/"/g, '""')}"`;
}

/**
 * Formats the visible 25-item LiveTrafficView packet feed into an RFC 4180 CSV string
 * for offline network forensics.
 */
export function formatTrafficFeedCsv(items: TrafficEventItem[], maxItems = 25): string {
  const header = [
    'Timestamp',
    'Sensor',
    'Source IP',
    'Source Port',
    'Destination IP',
    'Destination Port',
    'Transport',
    'Protocol',
    'Application',
    'Hostname',
    'Packet Size',
    'Confidence',
    'Evidence',
  ].join(',');

  const lines = items.slice(0, maxItems).map((item) =>
    [
      item.observedAt,
      item.sensorName,
      stripCidrLocal(item.srcIp),
      item.srcPort ?? '',
      stripCidrLocal(item.dstIp),
      item.dstPort ?? '',
      item.transport,
      item.protocol,
      item.appLabel,
      item.hostname || '',
      item.packetLength,
      item.confidence,
      item.detectionMethod || '',
    ]
      .map(escapeCsvCell)
      .join(',')
  );

  return [header, ...lines].join('\n');
}

export interface FlowSummaryCsvItem {
  lastSeenAt: string;
  firstSeenAt?: string;
  sensorName: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  transport: string;
  protocol: string;
  appLabel: string;
  confidence: string;
  packetCount: number;
  byteCount: number;
}

export function formatFlowSummariesCsv(flows: FlowSummaryCsvItem[], maxItems = 25): string {
  const header = [
    'Last Seen',
    'Sensor',
    'Source IP',
    'Source Port',
    'Destination IP',
    'Destination Port',
    'Transport',
    'Protocol',
    'Application',
    'Confidence',
    'Packets',
    'Bytes',
  ].join(',');

  const lines = flows.slice(0, maxItems).map((f) =>
    [
      f.lastSeenAt,
      f.sensorName,
      stripCidrLocal(f.srcIp),
      f.srcPort ?? '',
      stripCidrLocal(f.dstIp),
      f.dstPort ?? '',
      f.transport,
      f.protocol,
      f.appLabel,
      f.confidence,
      f.packetCount,
      f.byteCount,
    ]
      .map(escapeCsvCell)
      .join(',')
  );

  return [header, ...lines].join('\n');
}
