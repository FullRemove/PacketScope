import { stripCidrSuffix } from './ipUtils';
import { analyzeRtpJitter } from './rtpJitter';
import type { MosQualityRating } from './voipMos';

export type CdrMediaType = 'audio' | 'video' | 'signaling_only';
export type CdrNatPath = 'TURN Relay' | 'STUN ICE' | 'Direct / LAN';
export type CdrDisposition = 'completed' | 'active_or_ringing' | 'one_way_media' | 'failed';

export interface CdrPacketSample {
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
  sipCallIdHash?: string | null;
  rtpSeq?: number | null;
  rtpSsrc?: string | null;
  rtpPayloadType?: number | null;
  protocolEvidence?: string | null;
  stunMessageType?: string | null;
}

export interface CallDetailRecord {
  callId: string;
  sensorName: string;
  initiatorIp: string;
  responderIp: string;
  signalingProtocol: string;
  mediaProtocol: string;
  appLabel: string;
  mediaType: CdrMediaType;
  natPath: CdrNatPath;
  startedAt: string;
  endedAt: string;
  durationSec: number;
  setupDelayMs: number | null;
  signalingPackets: number;
  mediaPackets: number;
  natPackets: number;
  totalBytes: number;
  codecLabel: string | null;
  mosScore: number | null;
  mosRating: MosQualityRating | null;
  packetLossPct: number | null;
  sipCallIdHash: string | null;
  disposition: CdrDisposition;
}

export interface CallDetailRecordsSummary {
  totalCalls: number;
  completedCalls: number;
  oneWayOrFailedCalls: number;
  avgDurationSec: number;
  avgSetupDelayMs: number | null;
  avgMosScore: number | null;
  records: CallDetailRecord[];
}

const SIGNALING_PROTOS = new Set(['SIP', 'SIP/TLS', 'SIPS', 'H.323', 'H323', 'MGCP', 'SDP', 'SCCP', 'IAX2']);
const MEDIA_PROTOS = new Set(['RTP', 'SRTP', 'RTCP']);
const NAT_PROTOS = new Set(['STUN', 'TURN']);

function extractSipSignal(evidence?: string | null): { method: string | null; status: number | null } {
  if (!evidence) return { method: null, status: null };
  const methodMatch = evidence.match(/\bmethod\s+([A-Z]+)\b/i);
  const statusMatch = evidence.match(/\bstatus\s+(\d{3})\b/i);
  return {
    method: methodMatch ? methodMatch[1].toUpperCase() : null,
    status: statusMatch ? Number(statusMatch[1]) : null,
  };
}

export function buildCallDetailRecords(
  packets: CdrPacketSample[],
  options: { sessionGapMs?: number; maxRecords?: number } = {}
): CallDetailRecordsSummary {
  const sessionGapMs = options.sessionGapMs ?? 60_000;
  const maxRecords = options.maxRecords ?? 25;

  if (!packets || packets.length === 0) {
    return {
      totalCalls: 0,
      completedCalls: 0,
      oneWayOrFailedCalls: 0,
      avgDurationSec: 0,
      avgSetupDelayMs: null,
      avgMosScore: null,
      records: [],
    };
  }

  // Filter strictly to VoIP call signaling, NAT traversal, and media transport packets
  const relevant = packets
    .map((pkt) => ({
      ...pkt,
      ts: Date.parse(pkt.observedAt),
      protoUpper: String(pkt.protocol || '').toUpperCase(),
      cleanSrc: stripCidrSuffix(pkt.srcIp || ''),
      cleanDst: stripCidrSuffix(pkt.dstIp || ''),
    }))
    .filter(
      (p) =>
        Number.isFinite(p.ts) &&
        p.cleanSrc &&
        p.cleanDst &&
        (SIGNALING_PROTOS.has(p.protoUpper) ||
          MEDIA_PROTOS.has(p.protoUpper) ||
          NAT_PROTOS.has(p.protoUpper))
    )
    .sort((a, b) => a.ts - b.ts);

  if (relevant.length === 0) {
    return {
      totalCalls: 0,
      completedCalls: 0,
      oneWayOrFailedCalls: 0,
      avgDurationSec: 0,
      avgSetupDelayMs: null,
      avgMosScore: null,
      records: [],
    };
  }

  // Build endpoint-pair sessions split by sessionGapMs; also propagate sipCallIdHash when observed
  type SessionBucket = {
    sensorName: string;
    pairKey: string;
    initiatorIp: string;
    responderIp: string;
    sipCallIdHash: string | null;
    packets: typeof relevant;
  };

  const buckets: SessionBucket[] = [];
  const activeByPair = new Map<string, SessionBucket>();
  const bucketByCallHash = new Map<string, SessionBucket>();

  for (const pkt of relevant) {
    const aFirst = pkt.cleanSrc.localeCompare(pkt.cleanDst) <= 0;
    const epA = aFirst ? pkt.cleanSrc : pkt.cleanDst;
    const epB = aFirst ? pkt.cleanDst : pkt.cleanSrc;
    const sensorName = pkt.sensorName || 'Sensor';
    const pairKey = `${sensorName}|${epA}<->${epB}`;
    const callHash = pkt.sipCallIdHash?.trim() || null;

    let target: SessionBucket | undefined;
    if (callHash) {
      target = bucketByCallHash.get(`${sensorName}|${callHash}`);
    }
    if (!target) {
      const candidate = activeByPair.get(pairKey);
      if (candidate && pkt.ts - candidate.packets[candidate.packets.length - 1].ts <= sessionGapMs) {
        // Only split if both have distinct non-null SIP Call-ID hashes
        if (!callHash || !candidate.sipCallIdHash || callHash === candidate.sipCallIdHash) {
          target = candidate;
        }
      }
    }

    if (!target) {
      target = {
        sensorName,
        pairKey,
        initiatorIp: pkt.cleanSrc,
        responderIp: pkt.cleanDst,
        sipCallIdHash: callHash,
        packets: [],
      };
      buckets.push(target);
      activeByPair.set(pairKey, target);
    }

    if (callHash && !target.sipCallIdHash) {
      target.sipCallIdHash = callHash;
    }
    if (callHash) {
      bucketByCallHash.set(`${sensorName}|${callHash}`, target);
    }
    target.packets.push(pkt);
  }

  const records: CallDetailRecord[] = [];

  for (let idx = 0; idx < buckets.length; idx++) {
    const session = buckets[idx];
    const pkts = session.packets;
    // Skip isolated single NAT/STUN ping without any VoIP signaling or media
    const sigPkts = pkts.filter((p) => SIGNALING_PROTOS.has(p.protoUpper));
    const medPkts = pkts.filter((p) => MEDIA_PROTOS.has(p.protoUpper));
    const natPkts = pkts.filter((p) => NAT_PROTOS.has(p.protoUpper));

    if (sigPkts.length === 0 && medPkts.length < 2) continue;

    const firstSigTs = sigPkts[0]?.ts ?? null;
    const firstMedTs = medPkts[0]?.ts ?? null;
    let firstAnswerTs: number | null = null;
    let sawBye = false;
    let sawFailureStatus = false;

    for (const sp of sigPkts) {
      const info = extractSipSignal(sp.protocolEvidence);
      if (info.method === 'BYE' || info.method === 'CANCEL') sawBye = true;
      if (info.status !== null) {
        if (info.status >= 200 && info.status < 300 && firstAnswerTs === null) {
          firstAnswerTs = sp.ts;
        }
        if (info.status >= 400 && info.status !== 401 && info.status !== 407) {
          sawFailureStatus = true;
        }
      }
    }

    // Setup delay: time from first INVITE/signaling packet to first 200 OK or first RTP media packet
    let setupDelayMs: number | null = null;
    if (firstSigTs !== null) {
      const readyTs =
        firstAnswerTs !== null && firstMedTs !== null
          ? Math.min(firstAnswerTs, firstMedTs)
          : firstAnswerTs ?? firstMedTs;
      if (readyTs !== null && readyTs >= firstSigTs && readyTs - firstSigTs <= 30_000) {
        setupDelayMs = Math.round(readyTs - firstSigTs);
      }
    }

    const startedAt = pkts[0].observedAt;
    const endedAt = pkts[pkts.length - 1].observedAt;
    const durationSec = Number(Math.max(0, (pkts[pkts.length - 1].ts - pkts[0].ts) / 1000).toFixed(1));
    const totalBytes = pkts.reduce((sum, p) => sum + Math.max(0, Number(p.packetLength || 0)), 0);

    // Signaling & Media protocol names
    const sigCounts = new Map<string, number>();
    for (const sp of sigPkts) {
      const norm = sp.protoUpper === 'SDP' ? 'SIP' : sp.protoUpper;
      sigCounts.set(norm, (sigCounts.get(norm) || 0) + 1);
    }
    const signalingProtocol =
      Array.from(sigCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ||
      (sigPkts.length > 0 ? sigPkts[0].protoUpper : 'Media Only');

    const medCounts = new Map<string, number>();
    for (const mp of medPkts) {
      medCounts.set(mp.protoUpper, (medCounts.get(mp.protoUpper) || 0) + 1);
    }
    const mediaProtocol =
      Array.from(medCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] || 'None';

    const appCounts = new Map<string, number>();
    for (const p of pkts) {
      if (p.appLabel && p.appLabel !== 'Unclassified') {
        appCounts.set(p.appLabel, (appCounts.get(p.appLabel) || 0) + 1);
      }
    }
    const appLabel =
      Array.from(appCounts.entries()).sort((a, b) => b[1] - a[1])[0]?.[0] ||
      (sigPkts.length > 0 ? 'SIP / VoIP Infrastructure' : 'Unclassified');

    // NAT path classification
    const sawTurn = natPkts.some(
      (n) => n.protoUpper === 'TURN' || (n.stunMessageType || '').toUpperCase().includes('TURN')
    );
    const natPath: CdrNatPath = sawTurn
      ? 'TURN Relay'
      : natPkts.length > 0
      ? 'STUN ICE'
      : 'Direct / LAN';

    // Media type classification
    const hasVideoHint = pkts.some((p) => (p.sdpMedia || '').toLowerCase().includes('video'));
    const avgMediaBytes =
      medPkts.length > 0
        ? medPkts.reduce((sum, m) => sum + m.packetLength, 0) / medPkts.length
        : 0;
    const mediaType: CdrMediaType =
      medPkts.length === 0
        ? 'signaling_only'
        : hasVideoHint || avgMediaBytes >= 420
        ? 'video'
        : 'audio';

    // Compute MOS & Codec over correlated media packets
    let mosScore: number | null = null;
    let mosRating: MosQualityRating | null = null;
    let packetLossPct: number | null = null;
    let codecLabel: string | null = null;

    if (medPkts.length >= 2) {
      const rtpSummary = analyzeRtpJitter(
        medPkts.map((m) => ({
          observedAt: m.observedAt,
          sensorName: m.sensorName,
          srcIp: m.cleanSrc,
          srcPort: m.srcPort,
          dstIp: m.cleanDst,
          dstPort: m.dstPort,
          protocol: m.protoUpper,
          packetLength: m.packetLength,
          rtpSeq: m.rtpSeq,
          rtpSsrc: m.rtpSsrc,
          rtpPayloadType: m.rtpPayloadType,
        }))
      );
      if (rtpSummary.streams.length > 0) {
        mosScore = rtpSummary.overallMosScore;
        mosRating = rtpSummary.overallMosRating;
        packetLossPct = rtpSummary.overallAvgLossPct;
        codecLabel = rtpSummary.streams.find((s) => s.codecLabel)?.codecLabel || null;
      }
    }

    // Check bidirectional media symmetry for one-way audio/media detection
    const mediaDirs = new Set(medPkts.map((m) => `${m.cleanSrc}->${m.cleanDst}`));
    let disposition: CdrDisposition = 'active_or_ringing';
    if (sawFailureStatus && medPkts.length === 0) {
      disposition = 'failed';
    } else if (medPkts.length >= 4 && mediaDirs.size === 1 && sigPkts.length > 0) {
      disposition = 'one_way_media';
    } else if (sawBye || (medPkts.length >= 2 && sigPkts.length >= 1)) {
      disposition = 'completed';
    } else if (medPkts.length >= 2) {
      disposition = 'completed';
    }

    const callId =
      session.sipCallIdHash ||
      `cdr_${session.sensorName.replace(/[^a-zA-Z0-9]/g, '').slice(0, 8)}_${idx + 1}`;

    records.push({
      callId,
      sensorName: session.sensorName,
      initiatorIp: session.initiatorIp,
      responderIp: session.responderIp,
      signalingProtocol,
      mediaProtocol,
      appLabel,
      mediaType,
      natPath,
      startedAt,
      endedAt,
      durationSec,
      setupDelayMs,
      signalingPackets: sigPkts.length,
      mediaPackets: medPkts.length,
      natPackets: natPkts.length,
      totalBytes,
      codecLabel,
      mosScore,
      mosRating,
      packetLossPct,
      sipCallIdHash: session.sipCallIdHash,
      disposition,
    });
  }

  records.sort((a, b) => b.startedAt.localeCompare(a.startedAt));
  const trimmed = records.slice(0, maxRecords);

  const completedCalls = trimmed.filter((r) => r.disposition === 'completed').length;
  const oneWayOrFailedCalls = trimmed.filter(
    (r) => r.disposition === 'one_way_media' || r.disposition === 'failed'
  ).length;
  const avgDurationSec =
    trimmed.length > 0
      ? Number((trimmed.reduce((s, r) => s + r.durationSec, 0) / trimmed.length).toFixed(1))
      : 0;
  const setupDelays = trimmed
    .map((r) => r.setupDelayMs)
    .filter((d): d is number => d !== null);
  const avgSetupDelayMs =
    setupDelays.length > 0
      ? Math.round(setupDelays.reduce((s, d) => s + d, 0) / setupDelays.length)
      : null;
  const mosScores = trimmed
    .map((r) => r.mosScore)
    .filter((m): m is number => m !== null && m > 0);
  const avgMosScore =
    mosScores.length > 0
      ? Number((mosScores.reduce((s, m) => s + m, 0) / mosScores.length).toFixed(2))
      : null;

  return {
    totalCalls: trimmed.length,
    completedCalls,
    oneWayOrFailedCalls,
    avgDurationSec,
    avgSetupDelayMs,
    avgMosScore,
    records: trimmed,
  };
}
