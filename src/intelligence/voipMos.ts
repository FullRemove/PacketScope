export type MosQualityRating = 'excellent' | 'good' | 'fair' | 'poor' | 'bad';

export interface VoipMosInput {
  avgJitterMs: number;
  maxJitterMs?: number;
  packetLossPct: number;
  baseLatencyMs?: number;
}

export interface VoipMosResult {
  mosScore: number;
  rFactor: number;
  effectiveLatencyMs: number;
  rating: MosQualityRating;
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

export function classifyMosRating(mosScore: number): MosQualityRating {
  if (mosScore >= 4.3) return 'excellent';
  if (mosScore >= 4.0) return 'good';
  if (mosScore >= 3.6) return 'fair';
  if (mosScore >= 3.1) return 'poor';
  return 'bad';
}

/**
 * Estimates VoIP audio Mean Opinion Score (MOS, 1.0–4.5) using the ITU-T G.107 E-model.
 * Effective latency accounts for nominal one-way transport delay, adaptive jitter buffer
 * delay (2 * avgJitterMs), and codec framing lookahead (10ms).
 */
export function calculateVoipMos(input: VoipMosInput): VoipMosResult {
  const avgJitter = Math.max(0, Number.isFinite(input.avgJitterMs) ? input.avgJitterMs : 0);
  const packetLossPct = clamp(input.packetLossPct, 0, 100);
  const baseLatencyMs = clamp(input.baseLatencyMs ?? 20, 0, 1000);

  // Jitter buffer absorbs ~2x average jitter plus 10ms codec framing overhead
  const effectiveLatencyMs = Number((baseLatencyMs + avgJitter * 2 + 10).toFixed(2));

  // ITU-T G.107 delay impairment approximation
  const delayImpairment =
    effectiveLatencyMs < 160 ? effectiveLatencyMs / 40 : (effectiveLatencyMs - 120) / 10;

  // Packet loss impairment (G.711/VoIP standard linear E-model sensitivity 2.5 per % loss)
  const rawRFactor = 93.2 - delayImpairment - 2.5 * packetLossPct;
  const rFactor = Number(clamp(rawRFactor, 0, 100).toFixed(1));

  let mosRaw: number;
  if (rFactor <= 0) {
    mosRaw = 1.0;
  } else if (rFactor >= 100) {
    mosRaw = 4.5;
  } else {
    mosRaw = 1 + 0.035 * rFactor + rFactor * (rFactor - 60) * (100 - rFactor) * 7e-6;
  }

  const mosScore = Number(clamp(mosRaw, 1.0, 4.5).toFixed(2));

  return {
    mosScore,
    rFactor,
    effectiveLatencyMs,
    rating: classifyMosRating(mosScore),
  };
}
