import { calculateVoipMos } from './voipMos';
import type {
  VoipDegradationPattern,
  VoipMosTrendPoint,
} from '../types/packetscope';

export interface IntervalTrendSample {
  observedAt: string;
  intervalMs: number;
  jitterMs: number;
  lostPackets: number;
}

export interface VoipMosTrendAnalysis {
  mosTimeline: VoipMosTrendPoint[];
  mosPattern: VoipDegradationPattern;
  minMosScore: number;
  maxMosScore: number;
  degradedWindows: number;
}

function round2(n: number): number {
  return Number(n.toFixed(2));
}

export function buildVoipMosTrend(
  samples: IntervalTrendSample[],
  options: {
    baseLatencyMs?: number;
    degradationThreshold?: number;
    maxPoints?: number;
  } = {}
): VoipMosTrendAnalysis {
  const baseLatencyMs = options.baseLatencyMs ?? 20;
  const degradationThreshold = options.degradationThreshold ?? 3.6;
  const maxPoints = Math.max(4, Math.min(32, options.maxPoints ?? 18));

  if (!samples || samples.length < 2) {
    return {
      mosTimeline: [],
      mosPattern: 'healthy',
      minMosScore: 0,
      maxMosScore: 0,
      degradedWindows: 0,
    };
  }

  // Rolling window size scales smoothly with stream length while preserving short-call visibility
  const windowSize = Math.min(
    samples.length,
    Math.max(2, Math.ceil(samples.length / 8))
  );
  const availableWindows = samples.length - windowSize + 1;
  const step = Math.max(1, Math.ceil(availableWindows / maxPoints));

  const windowStarts: number[] = [];
  for (let start = 0; start <= samples.length - windowSize; start += step) {
    windowStarts.push(start);
  }
  const lastPossibleStart = samples.length - windowSize;
  if (
    windowStarts.length === 0 ||
    windowStarts[windowStarts.length - 1] !== lastPossibleStart
  ) {
    windowStarts.push(lastPossibleStart);
  }

  const mosTimeline: VoipMosTrendPoint[] = windowStarts.map((start, idx) => {
    const slice = samples.slice(start, start + windowSize);
    const avgJitterMs = round2(
      slice.reduce((sum, s) => sum + s.jitterMs, 0) / slice.length
    );
    const receivedCount = slice.length;
    const lostCount = slice.reduce((sum, s) => sum + Math.max(0, s.lostPackets), 0);
    const totalExpected = receivedCount + lostCount;
    const packetLossPct =
      totalExpected > 0 && lostCount > 0
        ? round2((lostCount / totalExpected) * 100)
        : 0;

    const mos = calculateVoipMos({
      avgJitterMs,
      packetLossPct,
      baseLatencyMs,
    });

    return {
      index: idx + 1,
      startedAt: slice[0].observedAt,
      observedAt: slice[slice.length - 1].observedAt,
      mosScore: mos.mosScore,
      rFactor: mos.rFactor,
      rating: mos.rating,
      avgJitterMs,
      packetLossPct,
      sampleCount: slice.length,
    };
  });

  const minMosScore = round2(Math.min(...mosTimeline.map((p) => p.mosScore)));
  const maxMosScore = round2(Math.max(...mosTimeline.map((p) => p.mosScore)));

  let degradedWindows = 0;
  let longestDegradedRun = 0;
  let currentDegradedRun = 0;

  for (const pt of mosTimeline) {
    if (pt.mosScore < degradationThreshold) {
      degradedWindows += 1;
      currentDegradedRun += 1;
      if (currentDegradedRun > longestDegradedRun) {
        longestDegradedRun = currentDegradedRun;
      }
    } else {
      currentDegradedRun = 0;
    }
  }

  let mosPattern: VoipDegradationPattern = 'healthy';
  if (degradedWindows > 0) {
    const degradedRatio = degradedWindows / mosTimeline.length;
    const tailDegraded =
      mosTimeline[mosTimeline.length - 1].mosScore < degradationThreshold;
    if (
      degradedRatio >= 0.45 ||
      longestDegradedRun >= Math.max(3, Math.ceil(mosTimeline.length * 0.4)) ||
      (tailDegraded && degradedWindows >= 2)
    ) {
      mosPattern = 'chronic_degradation';
    } else {
      mosPattern = 'transient_hiccup';
    }
  }

  return {
    mosTimeline,
    mosPattern,
    minMosScore,
    maxMosScore,
    degradedWindows,
  };
}
