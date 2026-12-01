/**
 * Metadata-Only Network Anomaly & Threat Detection Engine.
 *
 * Strictly uses header metadata (5-tuples, timestamps, DNS queries, and ASN/country cache):
 * 1. Port / SYN Scan Sweeps (distinct destination ports contacted per source -> destination pair)
 * 2. Periodic C2 Beaconing (low-variance periodic intervals to external endpoints)
 * 3. High-Entropy DNS Queries (Shannon entropy & label length screening for DNS tunneling / DGA)
 * 4. Unusual Outbound ASN / Country Shifts (first-seen external countries/ASNs outside baseline)
 */

import { isPrivateOrReservedIp, stripCidrSuffix } from './ipUtils';

export interface AnomalyPacketInput {
  observedAt: string;
  srcIp: string;
  dstIp: string;
  srcPort?: number | null;
  dstPort?: number | null;
  transport: string;
  protocol: string;
  dnsQuery?: string | null;
  packetLength?: number;
  sensorId?: string;
  sensorName?: string;
}

export interface PortScanFinding {
  srcIp: string;
  dstIp: string;
  distinctPorts: number;
  samplePorts: number[];
  packetCount: number;
  lastSeenAt: string;
}

export interface BeaconingFinding {
  srcIp: string;
  dstIp: string;
  dstPort: number | null;
  protocol: string;
  beaconCount: number;
  meanIntervalSec: number;
  coefficientOfVariation: number;
  regularityPct: number;
  lastSeenAt: string;
}

export interface HighEntropyDnsFinding {
  srcIp: string;
  domain: string;
  subdomainLabel: string;
  entropyBits: number;
  queryLength: number;
  queryCount: number;
  lastSeenAt: string;
}

export interface UnusualAsnFinding {
  dstIp: string;
  asn: string | null;
  orgName: string | null;
  countryCode: string | null;
  countryName: string | null;
  srcIps: string[];
  packetCount: number;
  lastSeenAt: string;
}

export interface MetadataAnomalyReport {
  portScans: PortScanFinding[];
  beaconing: BeaconingFinding[];
  highEntropyDns: HighEntropyDnsFinding[];
  unusualAsns: UnusualAsnFinding[];
  totalFindings: number;
}

export function computeShannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  let entropy = 0;
  const len = text.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(3));
}

export function detectPortScanSweeps(
  packets: AnomalyPacketInput[],
  minDistinctPorts = 12
): PortScanFinding[] {
  const byPair = new Map<
    string,
    { srcIp: string; dstIp: string; ports: Set<number>; packetCount: number; lastSeenAt: string }
  >();

  for (const p of packets) {
    if (!p.dstPort || p.dstPort <= 0) continue;
    const transport = (p.transport || '').toUpperCase();
    if (transport !== 'TCP' && transport !== 'UDP') continue;
    const srcIp = stripCidrSuffix(p.srcIp);
    const dstIp = stripCidrSuffix(p.dstIp);
    if (!srcIp || !dstIp || srcIp === dstIp) continue;

    const key = `${srcIp}->${dstIp}`;
    let entry = byPair.get(key);
    if (!entry) {
      entry = { srcIp, dstIp, ports: new Set(), packetCount: 0, lastSeenAt: p.observedAt };
      byPair.set(key, entry);
    }
    entry.ports.add(p.dstPort);
    entry.packetCount++;
    if (p.observedAt > entry.lastSeenAt) entry.lastSeenAt = p.observedAt;
  }

  return Array.from(byPair.values())
    .filter((e) => e.ports.size >= minDistinctPorts)
    .map((e) => ({
      srcIp: e.srcIp,
      dstIp: e.dstIp,
      distinctPorts: e.ports.size,
      samplePorts: Array.from(e.ports).sort((a, b) => a - b).slice(0, 10),
      packetCount: e.packetCount,
      lastSeenAt: e.lastSeenAt,
    }))
    .sort((a, b) => b.distinctPorts - a.distinctPorts)
    .slice(0, 20);
}

export function detectPeriodicBeaconing(
  packets: AnomalyPacketInput[],
  minObservations = 6,
  maxCv = 0.25
): BeaconingFinding[] {
  const byFlow = new Map<
    string,
    { srcIp: string; dstIp: string; dstPort: number | null; protocol: string; timestamps: number[]; lastSeenAt: string }
  >();

  for (const p of packets) {
    const srcIp = stripCidrSuffix(p.srcIp);
    const dstIp = stripCidrSuffix(p.dstIp);
    if (!srcIp || !dstIp || isPrivateOrReservedIp(dstIp)) continue;
    // Skip standard streaming media (RTP/STUN) since RTP has fixed 20ms pacing by design
    const protoUpper = (p.protocol || '').toUpperCase();
    if (protoUpper === 'RTP' || protoUpper === 'SRTP' || protoUpper === 'RTCP' || protoUpper === 'STUN' || protoUpper === 'TURN') {
      continue;
    }

    const ts = Date.parse(p.observedAt);
    if (!Number.isFinite(ts)) continue;
    const port = p.dstPort ?? null;
    const key = `${srcIp}->${dstIp}:${port ?? 0}:${protoUpper}`;
    let entry = byFlow.get(key);
    if (!entry) {
      entry = { srcIp, dstIp, dstPort: port, protocol: p.protocol, timestamps: [], lastSeenAt: p.observedAt };
      byFlow.set(key, entry);
    }
    entry.timestamps.push(ts);
    if (p.observedAt > entry.lastSeenAt) entry.lastSeenAt = p.observedAt;
  }

  const findings: BeaconingFinding[] = [];
  for (const e of byFlow.values()) {
    if (e.timestamps.length < minObservations) continue;
    const sorted = [...e.timestamps].sort((a, b) => a - b);
    const deltas: number[] = [];
    for (let i = 1; i < sorted.length; i++) {
      const diffSec = (sorted[i] - sorted[i - 1]) / 1000;
      if (diffSec >= 1) deltas.push(diffSec);
    }
    if (deltas.length < minObservations - 1) continue;

    const mean = deltas.reduce((s, d) => s + d, 0) / deltas.length;
    if (mean < 2 || mean > 3600) continue;
    const variance = deltas.reduce((s, d) => s + (d - mean) ** 2, 0) / deltas.length;
    const stdDev = Math.sqrt(variance);
    const cv = stdDev / mean;

    if (cv <= maxCv) {
      findings.push({
        srcIp: e.srcIp,
        dstIp: e.dstIp,
        dstPort: e.dstPort,
        protocol: e.protocol,
        beaconCount: e.timestamps.length,
        meanIntervalSec: Number(mean.toFixed(2)),
        coefficientOfVariation: Number(cv.toFixed(3)),
        regularityPct: Math.max(0, Math.min(100, Math.round((1 - cv) * 100))),
        lastSeenAt: e.lastSeenAt,
      });
    }
  }

  return findings.sort((a, b) => a.coefficientOfVariation - b.coefficientOfVariation).slice(0, 20);
}

export function detectHighEntropyDns(
  packets: AnomalyPacketInput[],
  minEntropyBits = 3.5,
  minLabelLength = 14
): HighEntropyDnsFinding[] {
  const byQuery = new Map<string, HighEntropyDnsFinding>();

  for (const p of packets) {
    const rawDomain = p.dnsQuery?.trim().toLowerCase().replace(/\.$/, '');
    if (!rawDomain) continue;
    const parts = rawDomain.split('.').filter(Boolean);
    if (parts.length < 2) continue;

    // Inspect longest non-TLD label (subdomain payload / DGA label)
    const candidateLabels = parts.slice(0, -1);
    let worstLabel = '';
    let worstEntropy = 0;
    for (const lbl of candidateLabels) {
      if (lbl.length < minLabelLength) continue;
      const ent = computeShannonEntropy(lbl);
      if (ent > worstEntropy) {
        worstEntropy = ent;
        worstLabel = lbl;
      }
    }

    if (!worstLabel || worstEntropy < minEntropyBits) continue;

    const srcIp = stripCidrSuffix(p.srcIp);
    const key = `${srcIp}|${rawDomain}`;
    const existing = byQuery.get(key);
    if (existing) {
      existing.queryCount++;
      if (p.observedAt > existing.lastSeenAt) existing.lastSeenAt = p.observedAt;
    } else {
      byQuery.set(key, {
        srcIp,
        domain: rawDomain,
        subdomainLabel: worstLabel,
        entropyBits: worstEntropy,
        queryLength: rawDomain.length,
        queryCount: 1,
        lastSeenAt: p.observedAt,
      });
    }
  }

  return Array.from(byQuery.values())
    .sort((a, b) => b.entropyBits - a.entropyBits || b.queryCount - a.queryCount)
    .slice(0, 25);
}

export function detectUnusualAsnShifts(
  packets: AnomalyPacketInput[],
  ipIntelMap: Map<string, { asn: string | null; orgName: string | null; countryCode: string | null; countryName: string | null } | null>,
  baselineCountries: Set<string> = new Set()
): UnusualAsnFinding[] {
  const byCountry = new Map<
    string,
    {
      countryCode: string;
      countryName: string | null;
      dstIp: string;
      asn: string | null;
      orgName: string | null;
      srcIps: Set<string>;
      packetCount: number;
      lastSeenAt: string;
    }
  >();

  const countryPacketCounts = new Map<string, number>();

  for (const p of packets) {
    const dstIp = stripCidrSuffix(p.dstIp);
    if (!dstIp || isPrivateOrReservedIp(dstIp)) continue;
    const intel = ipIntelMap.get(dstIp);
    if (!intel || !intel.countryCode) continue;

    const cc = intel.countryCode.toUpperCase();
    countryPacketCounts.set(cc, (countryPacketCounts.get(cc) || 0) + 1);

    const srcIp = stripCidrSuffix(p.srcIp);
    let entry = byCountry.get(`${cc}:${dstIp}`);
    if (!entry) {
      entry = {
        countryCode: cc,
        countryName: intel.countryName,
        dstIp,
        asn: intel.asn,
        orgName: intel.orgName,
        srcIps: new Set(),
        packetCount: 0,
        lastSeenAt: p.observedAt,
      };
      byCountry.set(`${cc}:${dstIp}`, entry);
    }
    if (srcIp) entry.srcIps.add(srcIp);
    entry.packetCount++;
    if (p.observedAt > entry.lastSeenAt) entry.lastSeenAt = p.observedAt;
  }

  // Countries with dominant baseline volume (>15% of external traffic) are excluded unless explicitly outside baseline
  const totalExternal = Array.from(countryPacketCounts.values()).reduce((s, c) => s + c, 0);
  const findings: UnusualAsnFinding[] = [];

  for (const entry of byCountry.values()) {
    const ccTotal = countryPacketCounts.get(entry.countryCode) || 0;
    const share = totalExternal > 0 ? ccTotal / totalExternal : 0;
    const isBaseline = baselineCountries.has(entry.countryCode) || (baselineCountries.size === 0 && share >= 0.2);
    if (isBaseline) continue;

    findings.push({
      dstIp: entry.dstIp,
      asn: entry.asn,
      orgName: entry.orgName,
      countryCode: entry.countryCode,
      countryName: entry.countryName,
      srcIps: Array.from(entry.srcIps).slice(0, 5),
      packetCount: entry.packetCount,
      lastSeenAt: entry.lastSeenAt,
    });
  }

  return findings.sort((a, b) => a.packetCount - b.packetCount).slice(0, 20);
}

export function analyzeMetadataAnomalies(
  packets: AnomalyPacketInput[],
  ipIntelMap: Map<string, { asn: string | null; orgName: string | null; countryCode: string | null; countryName: string | null } | null>,
  baselineCountries: Set<string> = new Set()
): MetadataAnomalyReport {
  const portScans = detectPortScanSweeps(packets);
  const beaconing = detectPeriodicBeaconing(packets);
  const highEntropyDns = detectHighEntropyDns(packets);
  const unusualAsns = detectUnusualAsnShifts(packets, ipIntelMap, baselineCountries);

  return {
    portScans,
    beaconing,
    highEntropyDns,
    unusualAsns,
    totalFindings: portScans.length + beaconing.length + highEntropyDns.length + unusualAsns.length,
  };
}
