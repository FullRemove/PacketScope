import type {
  ProtocolAnalysisJsonReport,
  ProtocolDropdownOption,
  ProtocolRecentEventItem,
  ProtocolSummaryItem,
} from '../types/packetscope';

export const COMMON_NETWORK_PROTOCOLS = ['TCP', 'UDP', 'HTTPS', 'DNS'] as const;

interface ProtocolPresetMeta {
  protocol: string;
  description: string;
  aliases: string[];
}

const COMMON_PRESETS: ProtocolPresetMeta[] = [
  {
    protocol: 'TCP',
    description: 'Transmission Control Protocol',
    aliases: ['tcp', 'transmission', 'stream', 'transport'],
  },
  {
    protocol: 'UDP',
    description: 'User Datagram Protocol',
    aliases: ['udp', 'datagram', 'transport'],
  },
  {
    protocol: 'HTTPS',
    description: 'Encrypted Web & TLS (Port 443 / TLS)',
    aliases: ['https', 'tls', 'ssl', '443', 'encrypted web', 'http/2'],
  },
  {
    protocol: 'DNS',
    description: 'Domain Name System',
    aliases: ['dns', 'domain', '53', 'lookup', 'resolver'],
  },
];

const PROTOCOL_DESCRIPTION_HINTS: Record<string, string> = {
  TLS: 'Transport Layer Security',
  QUIC: 'UDP Multiplexed Encrypted Transport (HTTP/3)',
  HTTP: 'Hypertext Transfer Protocol',
  SIP: 'Session Initiation Protocol (VoIP)',
  'SIP/TLS': 'Encrypted SIP VoIP Signaling',
  SIPS: 'Secure SIP VoIP Signaling',
  RTP: 'Real-Time Transport Protocol (Voice/Video)',
  SRTP: 'Secure Real-Time Transport Protocol',
  RTCP: 'RTP Control Protocol',
  STUN: 'Session Traversal Utilities for NAT',
  TURN: 'Traversal Using Relays around NAT',
  DTLS: 'Datagram Transport Layer Security',
  SDP: 'Session Description Protocol',
  'H.323': 'H.323 Multimedia Signaling',
  MGCP: 'Media Gateway Control Protocol',
  SCCP: 'Skinny Call Control Protocol',
  IAX2: 'Inter-Asterisk eXchange',
  MQTT: 'Message Queuing Telemetry Transport',
  MQTTS: 'Encrypted MQTT Messaging',
  XMPP: 'Extensible Messaging and Presence Protocol',
  MTPROTO: 'Telegram MTProto Signaling',
  MDNS: 'Multicast DNS Discovery',
  DHCP: 'Dynamic Host Configuration Protocol',
  SSDP: 'Simple Service Discovery Protocol',
  ICMP: 'Internet Control Message Protocol',
  ICMPV6: 'ICMP for IPv6',
};

function normProto(value?: string | null): string {
  return (value || '').trim().toUpperCase();
}

export function isHttpsLikeSummaryRow(row: ProtocolSummaryItem): boolean {
  const p = normProto(row.protocol);
  if (p === 'HTTPS') return true;
  if (p === 'TLS') return true;
  if (p === 'QUIC' && (row.port443Count ?? 0) > 0) return true;
  return false;
}

export function isHttpsLikeRecentRow(row: ProtocolRecentEventItem): boolean {
  const p = normProto(row.protocol);
  const t = normProto(row.transport);
  if (p === 'HTTPS') return true;
  if (p === 'TLS') return true;
  if (p === 'QUIC' && (row.srcPort === 443 || row.dstPort === 443)) return true;
  if (t === 'TCP' && (row.srcPort === 443 || row.dstPort === 443)) return true;
  return false;
}

export function matchesProtocolSummary(
  row: ProtocolSummaryItem,
  selectedProtocol: string
): boolean {
  const target = normProto(selectedProtocol);
  if (!target || target === 'ALL') return true;

  const rowProto = normProto(row.protocol);
  const transports = (row.transports || []).map((t) => normProto(t));

  if (target === 'TCP' || target === 'UDP') {
    if (rowProto === target) return true;
    if (row.transportCounts && (row.transportCounts[target]?.totalObservations ?? 0) > 0) {
      return true;
    }
    return transports.includes(target);
  }

  if (target === 'HTTPS') {
    return isHttpsLikeSummaryRow(row);
  }

  return rowProto === target;
}

export function projectProtocolSummaryRow(
  row: ProtocolSummaryItem,
  selectedProtocol: string
): ProtocolSummaryItem {
  const target = normProto(selectedProtocol);
  if (target === 'TCP' || target === 'UDP') {
    const scoped = row.transportCounts?.[target];
    if (scoped && scoped.totalObservations > 0) {
      return {
        ...row,
        totalObservations: scoped.totalObservations,
        confirmedCount: scoped.confirmedCount,
        heuristicCount: scoped.heuristicCount,
        totalBytes: scoped.totalBytes ?? row.totalBytes ?? 0,
      };
    }
  }
  return row;
}

export function matchesProtocolRecent(
  row: ProtocolRecentEventItem,
  selectedProtocol: string
): boolean {
  const target = normProto(selectedProtocol);
  if (!target || target === 'ALL') return true;

  const rowProto = normProto(row.protocol);
  const rowTransport = normProto(row.transport);

  if (target === 'TCP' || target === 'UDP') {
    return rowProto === target || rowTransport === target;
  }

  if (target === 'HTTPS') {
    return isHttpsLikeRecentRow(row);
  }

  return rowProto === target;
}

export function countObservationsForProtocol(
  protocol: string,
  summary: ProtocolSummaryItem[],
  recent: ProtocolRecentEventItem[]
): number {
  const target = normProto(protocol);
  if (!target || target === 'ALL') {
    return summary.reduce((acc, row) => acc + (row.totalObservations || 0), 0);
  }

  if (summary.length > 0) {
    let total = 0;
    for (const row of summary) {
      if (matchesProtocolSummary(row, target)) {
        const projected = projectProtocolSummaryRow(row, target);
        total += projected.totalObservations || 0;
      }
    }
    if (total > 0) return total;
  }

  let recentMatches = 0;
  for (const r of recent) {
    if (matchesProtocolRecent(r, target)) recentMatches++;
  }
  return recentMatches;
}

export function buildProtocolDropdownOptions(
  summary: ProtocolSummaryItem[],
  recent: ProtocolRecentEventItem[],
  searchQuery = ''
): ProtocolDropdownOption[] {
  const commonSet = new Set<string>(COMMON_NETWORK_PROTOCOLS);
  const options: ProtocolDropdownOption[] = [];

  for (const preset of COMMON_PRESETS) {
    options.push({
      protocol: preset.protocol,
      label: preset.protocol,
      category: 'common',
      observationCount: countObservationsForProtocol(preset.protocol, summary, recent),
      description: preset.description,
      aliases: preset.aliases,
    });
  }

  const observedMap = new Map<string, { label: string; count: number }>();
  for (const row of summary) {
    const key = normProto(row.protocol);
    if (!key || commonSet.has(key)) continue;
    const prev = observedMap.get(key);
    observedMap.set(key, {
      label: prev?.label || row.protocol,
      count: (prev?.count ?? 0) + (row.totalObservations || 0),
    });
  }
  for (const r of recent) {
    const key = normProto(r.protocol);
    if (!key || commonSet.has(key) || observedMap.has(key)) continue;
    observedMap.set(key, { label: r.protocol, count: 1 });
  }

  const observedSorted = Array.from(observedMap.entries()).sort((a, b) => {
    if (b[1].count !== a[1].count) return b[1].count - a[1].count;
    return a[1].label.localeCompare(b[1].label);
  });

  for (const [key, info] of observedSorted) {
    const desc = PROTOCOL_DESCRIPTION_HINTS[key] || `${info.label} protocol`;
    options.push({
      protocol: info.label,
      label: info.label,
      category: 'observed',
      observationCount: info.count,
      description: desc,
      aliases: [key.toLowerCase(), desc.toLowerCase()],
    });
  }

  const q = searchQuery.trim().toLowerCase();
  if (!q) return options;

  return options.filter(
    (opt) =>
      opt.label.toLowerCase().includes(q) ||
      opt.protocol.toLowerCase().includes(q) ||
      opt.description.toLowerCase().includes(q) ||
      opt.aliases.some((alias) => alias.includes(q))
  );
}

const VOIP_RELEVANT_PROTOCOLS = new Set([
  'UDP',
  'RTP',
  'SRTP',
  'RTCP',
  'SIP',
  'SIP/TLS',
  'SIPS',
  'SDP',
  'H.323',
  'H323',
  'MGCP',
  'SCCP',
  'IAX2',
  'STUN',
  'TURN',
  'DTLS',
  'WEBRTC',
  'ZRTP',
]);

export function isVoipSectionVisibleForProtocol(selectedProtocol: string): boolean {
  const target = normProto(selectedProtocol);
  if (!target || target === 'ALL') return true;
  return VOIP_RELEVANT_PROTOCOLS.has(target);
}

export function buildProtocolAnalysisJsonReport(params: {
  protocols: ProtocolSummaryItem[];
  roleFilter: string;
  selectedProtocol: string;
  generatedAt?: string;
}): ProtocolAnalysisJsonReport {
  const { protocols, roleFilter, selectedProtocol, generatedAt } = params;
  const normalizedTarget = normProto(selectedProtocol);
  const scopedTransport =
    normalizedTarget === 'TCP' || normalizedTarget === 'UDP' ? normalizedTarget : null;

  const entries = protocols.map((row) => {
    const totalPackets = Number(row.totalObservations) || 0;
    const totalBytes = Number(row.totalBytes) || 0;
    const confirmedPackets = Number(row.confirmedCount) || 0;
    const heuristicPackets = Number(row.heuristicCount) || 0;
    const transports = scopedTransport
      ? [scopedTransport]
      : Array.isArray(row.transports)
        ? [...row.transports]
        : [];

    return {
      protocol: row.protocol,
      protocolRole: row.protocolRole,
      totalPackets,
      totalBytes,
      confirmedPackets,
      heuristicPackets,
      transports,
      lastSeenAt: row.lastSeenAt,
    };
  });

  const totals = entries.reduce(
    (acc, item) => {
      acc.totalPackets += item.totalPackets;
      acc.totalBytes += item.totalBytes;
      acc.confirmedPackets += item.confirmedPackets;
      acc.heuristicPackets += item.heuristicPackets;
      return acc;
    },
    {
      activeProtocolsCount: entries.length,
      totalPackets: 0,
      totalBytes: 0,
      confirmedPackets: 0,
      heuristicPackets: 0,
    }
  );

  return {
    reportType: 'packetscope_protocol_analysis',
    generatedAt: generatedAt || new Date().toISOString(),
    filters: {
      roleFilter: roleFilter || 'all',
      selectedProtocol: selectedProtocol.trim() ? selectedProtocol.trim() : null,
    },
    totals,
    protocols: entries,
  };
}
