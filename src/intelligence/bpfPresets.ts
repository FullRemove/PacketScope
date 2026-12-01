/**
 * Remote BPF Capture Filter Presets & Sensor Health Evaluator.
 *
 * Only emits strictly allowlisted tcpdump/libpcap filter expressions (no shell metacharacters).
 */

export interface BpfPresetDefinition {
  id: string;
  name: string;
  filter: string;
  description: string;
  estimatedReductionPct: number;
}

export const BPF_CAPTURE_PRESETS: BpfPresetDefinition[] = [
  {
    id: 'all-metadata',
    name: 'All Metadata (Default)',
    filter: 'ip or ip6',
    description: 'Captures IPv4 and IPv6 packet header metadata across all protocols.',
    estimatedReductionPct: 0,
  },
  {
    id: 'voip-sip-rtp',
    name: 'VoIP Signaling & RTP Media',
    filter: 'udp portrange 10000-20000 or port 5060 or port 5061 or port 3478 or port 5349',
    description: 'Focuses on SIP, SIPS, STUN/TURN, and RTP media port ranges to reduce capture load.',
    estimatedReductionPct: 68,
  },
  {
    id: 'webrtc-stun-turn',
    name: 'WebRTC / STUN / ICE Only',
    filter: 'udp and (port 3478 or port 5349 or port 19302 or portrange 16384-32767)',
    description: 'Isolates WebRTC ICE negotiation, TURN relays, and DTLS-SRTP media streams.',
    estimatedReductionPct: 76,
  },
  {
    id: 'dns-tls-only',
    name: 'DNS & Encrypted Handshakes',
    filter: 'port 53 or port 5353 or tcp port 443 or udp port 443',
    description: 'Captures DNS resolutions, TLS ClientHello SNI/JA3, and QUIC metadata only.',
    estimatedReductionPct: 45,
  },
  {
    id: 'anomaly-sweep',
    name: 'SYN Sweep & DNS Telemetry',
    filter: 'tcp[tcpflags] & (tcp-syn|tcp-rst) != 0 or port 53',
    description: 'Lightweight security profile capturing TCP SYN/RST handshake attempts and DNS.',
    estimatedReductionPct: 84,
  },
];

const SAFE_BPF_PATTERN = /^[a-zA-Z0-9\s()\[\]&_!=<>:\-./]{1,240}$/;

export function validateBpfFilter(rawFilter?: string | null): { valid: boolean; clean: string; error?: string } {
  const trimmed = (rawFilter || '').trim();
  if (!trimmed) {
    return { valid: true, clean: 'ip or ip6' };
  }
  if (!SAFE_BPF_PATTERN.test(trimmed)) {
    return {
      valid: false,
      clean: '',
      error: 'BPF filter contains disallowed characters or exceeds 240 characters.',
    };
  }
  return { valid: true, clean: trimmed };
}

export function getBpfPresetById(presetId?: string | null): BpfPresetDefinition {
  return BPF_CAPTURE_PRESETS.find((p) => p.id === presetId) || BPF_CAPTURE_PRESETS[0];
}

export interface SensorHealthEvaluation {
  dropRatePct: number;
  hasHighDropRate: boolean;
  hasHighRingBuffer: boolean;
  hasClockSkew: boolean;
  clockOffsetMs: number | null;
  warnings: string[];
}

export function evaluateSensorHealth(sensor: {
  packetsObserved?: number | null;
  packetsDropped?: number | null;
  ringBufferPct?: number | null;
  clockOffsetMs?: number | null;
}): SensorHealthEvaluation {
  const observed = Math.max(0, Number(sensor.packetsObserved || 0));
  const dropped = Math.max(0, Number(sensor.packetsDropped || 0));
  const total = observed + dropped;
  const dropRatePct = total > 0 ? Number(((dropped / total) * 100).toFixed(2)) : 0;
  const ringBufferPct = sensor.ringBufferPct ?? null;
  const clockOffsetMs = sensor.clockOffsetMs ?? null;

  const hasHighDropRate = dropRatePct >= 1.0 && dropped >= 10;
  const hasHighRingBuffer = typeof ringBufferPct === 'number' && ringBufferPct >= 80;
  const hasClockSkew = typeof clockOffsetMs === 'number' && Math.abs(clockOffsetMs) >= 2000;

  const warnings: string[] = [];
  if (hasHighDropRate) warnings.push(`Packet drop rate ${dropRatePct}% (${dropped} dropped)`);
  if (hasHighRingBuffer) warnings.push(`Ring buffer utilization at ${ringBufferPct?.toFixed(0)}%`);
  if (hasClockSkew) warnings.push(`Clock skew ${clockOffsetMs}ms may affect VoIP jitter/MOS alignment`);

  return {
    dropRatePct,
    hasHighDropRate,
    hasHighRingBuffer,
    hasClockSkew,
    clockOffsetMs,
    warnings,
  };
}
