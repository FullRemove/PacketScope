/**
 * TLS ClientHello Fingerprint Intelligence (JA3 / JA4 / ALPN / Cipher Suites).
 *
 * Strictly analyzes handshake metadata only (cipher list, ALPN, SNI, JA3/JA4 hashes).
 * Never inspects encrypted application payloads or private certificates/secrets.
 */

export interface TlsSignatureMatch {
  clientFamily: string;
  category: 'browser' | 'voip_client' | 'cli_runtime' | 'messaging_client' | 'unknown';
  confidence: 'MEDIUM' | 'LOW';
  description: string;
}

const KNOWN_JA3_SIGNATURES: Record<string, TlsSignatureMatch> = {
  // Chrome / Chromium / Electron (Zoom, Teams, Slack, Discord desktop clients often share Chromium BoringSSL JA3)
  'cd08e31494f9531f560d64c695473da9': {
    clientFamily: 'Chromium / BoringSSL Stack',
    category: 'browser',
    confidence: 'MEDIUM',
    description: 'Chrome, Edge, or Electron-based desktop app TLS 1.3 handshake',
  },
  '773906b0efdefa24a7f2b8eb6985bf37': {
    clientFamily: 'Chromium / BoringSSL (Modern)',
    category: 'browser',
    confidence: 'MEDIUM',
    description: 'Modern Chromium / WebRTC TLS client profile',
  },
  // Firefox NSS
  '839bbe3ed07fed922ded5aaf714d6842': {
    clientFamily: 'Mozilla Firefox (NSS)',
    category: 'browser',
    confidence: 'MEDIUM',
    description: 'Firefox NSS TLS 1.3 handshake profile',
  },
  // curl / libcurl / OpenSSL
  '456523fc94726331a4d5a2e1d40b2cd7': {
    clientFamily: 'OpenSSL / libcurl CLI',
    category: 'cli_runtime',
    confidence: 'MEDIUM',
    description: 'Standard OpenSSL or cURL command-line client',
  },
  // Python requests / urllib3
  '3b5074b1b5d032e5620f69f9f700ff0e': {
    clientFamily: 'Python urllib3 / Requests',
    category: 'cli_runtime',
    confidence: 'MEDIUM',
    description: 'Automated Python HTTPS client stack',
  },
  // Go net/http
  '1927d9b842b8e2e61d39f4e2a50a31c9': {
    clientFamily: 'Go crypto/tls',
    category: 'cli_runtime',
    confidence: 'LOW',
    description: 'Go standard library TLS client',
  },
};

const KNOWN_JA4_PREFIXES: Array<{ prefix: string; match: TlsSignatureMatch }> = [
  {
    prefix: 't13d1516h2_',
    match: {
      clientFamily: 'Chromium / WebRTC Stack (JA4)',
      category: 'browser',
      confidence: 'MEDIUM',
      description: 'TLS 1.3 SNI + HTTP/2 ALPN modern browser/WebRTC profile',
    },
  },
  {
    prefix: 't13d1715h2_',
    match: {
      clientFamily: 'Mozilla NSS Profile (JA4)',
      category: 'browser',
      confidence: 'MEDIUM',
      description: 'TLS 1.3 SNI + HTTP/2 ALPN NSS profile',
    },
  },
  {
    prefix: 'q13d0312h3_',
    match: {
      clientFamily: 'QUIC / HTTP3 Client (JA4)',
      category: 'browser',
      confidence: 'MEDIUM',
      description: 'QUIC v1 + h3 ALPN encrypted transport client',
    },
  },
];

export function sanitizeTlsFingerprint(raw?: string | null, maxLen = 64): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9._:/-]/g, '').slice(0, maxLen);
  return cleaned.length > 0 ? cleaned : null;
}

export function classifyTlsFingerprint(params: {
  ja3?: string | null;
  ja4?: string | null;
  alpn?: string | null;
  cipherSuite?: string | null;
}): TlsSignatureMatch | null {
  const ja3 = params.ja3?.trim().toLowerCase();
  if (ja3 && KNOWN_JA3_SIGNATURES[ja3]) {
    return KNOWN_JA3_SIGNATURES[ja3];
  }

  const ja4 = params.ja4?.trim().toLowerCase();
  if (ja4) {
    for (const entry of KNOWN_JA4_PREFIXES) {
      if (ja4.startsWith(entry.prefix)) {
        return entry.match;
      }
    }
  }

  const alpn = params.alpn?.trim().toLowerCase();
  if (alpn === 'h3' || alpn === 'h2') {
    return {
      clientFamily: alpn === 'h3' ? 'HTTP/3 over QUIC Client' : 'HTTP/2 TLS Client',
      category: 'browser',
      confidence: 'LOW',
      description: `Observed ALPN ${alpn} negotiation`,
    };
  }
  if (alpn === 'stun.nat-discovery' || alpn === 'webrtc') {
    return {
      clientFamily: 'WebRTC / STUN TLS Client',
      category: 'voip_client',
      confidence: 'MEDIUM',
      description: `Realtime communications ALPN (${alpn})`,
    };
  }

  return null;
}

export interface TlsFingerprintRowInput {
  tlsJa3?: string | null;
  tlsJa4?: string | null;
  tlsAlpn?: string | null;
  tlsCipherSuite?: string | null;
  tlsVersion?: string | null;
  tlsSni?: string | null;
  appLabel?: string | null;
  packetLength?: number;
  observedAt: string;
}

export interface TlsFingerprintSummaryItem {
  fingerprintKey: string;
  ja3: string | null;
  ja4: string | null;
  alpn: string | null;
  cipherSuite: string | null;
  tlsVersion: string | null;
  clientFamily: string;
  category: string;
  packetCount: number;
  totalBytes: number;
  sniMissingCount: number;
  sampleSni: string | null;
  topApps: string[];
  lastSeenAt: string;
}

export interface TlsIntelligenceSummary {
  totalTlsPackets: number;
  fingerprintedPackets: number;
  echOrNoSniPackets: number;
  uniqueFingerprints: number;
  alpnDistribution: Array<{ alpn: string; packets: number }>;
  fingerprints: TlsFingerprintSummaryItem[];
}

export function aggregateTlsFingerprints(rows: TlsFingerprintRowInput[]): TlsIntelligenceSummary {
  let totalTlsPackets = 0;
  let fingerprintedPackets = 0;
  let echOrNoSniPackets = 0;
  const alpnMap = new Map<string, number>();
  const fpMap = new Map<
    string,
    {
      ja3: string | null;
      ja4: string | null;
      alpn: string | null;
      cipherSuite: string | null;
      tlsVersion: string | null;
      clientFamily: string;
      category: string;
      packetCount: number;
      totalBytes: number;
      sniMissingCount: number;
      sampleSni: string | null;
      apps: Map<string, number>;
      lastSeenAt: string;
    }
  >();

  for (const r of rows) {
    const ja3 = sanitizeTlsFingerprint(r.tlsJa3, 64);
    const ja4 = sanitizeTlsFingerprint(r.tlsJa4, 64);
    const alpn = sanitizeTlsFingerprint(r.tlsAlpn, 32);
    const cipherSuite = sanitizeTlsFingerprint(r.tlsCipherSuite, 64);
    const tlsVersion = sanitizeTlsFingerprint(r.tlsVersion, 24);
    if (!ja3 && !ja4 && !alpn && !cipherSuite && !r.tlsSni) continue;

    totalTlsPackets++;
    if (!r.tlsSni) echOrNoSniPackets++;
    if (alpn) {
      alpnMap.set(alpn, (alpnMap.get(alpn) || 0) + 1);
    }

    if (!ja3 && !ja4 && !cipherSuite && !alpn) continue;
    fingerprintedPackets++;

    const key = [ja4 || '-', ja3 || '-', alpn || '-', cipherSuite || '-'].join('|');
    const sig = classifyTlsFingerprint({ ja3, ja4, alpn, cipherSuite });

    let entry = fpMap.get(key);
    if (!entry) {
      entry = {
        ja3,
        ja4,
        alpn,
        cipherSuite,
        tlsVersion,
        clientFamily: sig?.clientFamily || 'Unmapped TLS Profile',
        category: sig?.category || 'unknown',
        packetCount: 0,
        totalBytes: 0,
        sniMissingCount: 0,
        sampleSni: r.tlsSni || null,
        apps: new Map(),
        lastSeenAt: r.observedAt,
      };
      fpMap.set(key, entry);
    }

    entry.packetCount++;
    entry.totalBytes += Math.max(0, r.packetLength || 0);
    if (!r.tlsSni) entry.sniMissingCount++;
    if (!entry.sampleSni && r.tlsSni) entry.sampleSni = r.tlsSni;
    if (!entry.tlsVersion && tlsVersion) entry.tlsVersion = tlsVersion;
    if (r.observedAt > entry.lastSeenAt) entry.lastSeenAt = r.observedAt;
    if (r.appLabel && r.appLabel !== 'Unclassified') {
      entry.apps.set(r.appLabel, (entry.apps.get(r.appLabel) || 0) + 1);
    }
  }

  const fingerprints: TlsFingerprintSummaryItem[] = Array.from(fpMap.entries())
    .map(([fingerprintKey, e]) => ({
      fingerprintKey,
      ja3: e.ja3,
      ja4: e.ja4,
      alpn: e.alpn,
      cipherSuite: e.cipherSuite,
      tlsVersion: e.tlsVersion,
      clientFamily: e.clientFamily,
      category: e.category,
      packetCount: e.packetCount,
      totalBytes: e.totalBytes,
      sniMissingCount: e.sniMissingCount,
      sampleSni: e.sampleSni,
      topApps: Array.from(e.apps.entries())
        .sort((a, b) => b[1] - a[1])
        .slice(0, 3)
        .map(([name]) => name),
      lastSeenAt: e.lastSeenAt,
    }))
    .sort((a, b) => b.packetCount - a.packetCount)
    .slice(0, 50);

  const alpnDistribution = Array.from(alpnMap.entries())
    .map(([alpn, packets]) => ({ alpn, packets }))
    .sort((a, b) => b.packets - a.packets);

  return {
    totalTlsPackets,
    fingerprintedPackets,
    echOrNoSniPackets,
    uniqueFingerprints: fingerprints.length,
    alpnDistribution,
    fingerprints,
  };
}
