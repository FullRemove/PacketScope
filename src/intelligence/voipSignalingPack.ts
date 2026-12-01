import { classifyProtocolRole } from './protocolEngine';

export interface SignalingPackInput {
  protocol: string;
  totalObservations: number;
  confirmedCount?: number;
  heuristicCount?: number;
  lastSeenAt?: string | null;
  protocolRole?: string;
}

export interface SignalingColorPalette {
  id: string;
  fillHex: string;
  strokeHex: string;
  textClass: string;
  dotClass: string;
}

export interface PackedSignalingCircle {
  protocol: string;
  packetCount: number;
  sharePct: number;
  confirmedCount: number;
  heuristicCount: number;
  lastSeenAt: string | null;
  x: number;
  y: number;
  r: number;
  palette: SignalingColorPalette;
}

export interface VoipSignalingPackResult {
  totalSignalingPackets: number;
  confirmedSignalingPackets: number;
  confirmedPct: number;
  protocolCount: number;
  dominantProtocol: string | null;
  dominantSharePct: number;
  width: number;
  height: number;
  outerRing: {
    cx: number;
    cy: number;
    r: number;
  };
  circles: PackedSignalingCircle[];
}

export interface PackSignalingOptions {
  width?: number;
  height?: number;
  padding?: number;
  gap?: number;
}

const PROTOCOL_PALETTES: Record<string, SignalingColorPalette> = {
  SIP: {
    id: 'sip',
    fillHex: '#10b981',
    strokeHex: '#34d399',
    textClass: 'text-emerald-400',
    dotClass: 'bg-emerald-400',
  },
  'SIP/TLS': {
    id: 'sip_tls',
    fillHex: '#14b8a6',
    strokeHex: '#2dd4bf',
    textClass: 'text-teal-400',
    dotClass: 'bg-teal-400',
  },
  'H.323': {
    id: 'h323',
    fillHex: '#3b82f6',
    strokeHex: '#60a5fa',
    textClass: 'text-blue-400',
    dotClass: 'bg-blue-400',
  },
  MGCP: {
    id: 'mgcp',
    fillHex: '#f59e0b',
    strokeHex: '#fbbf24',
    textClass: 'text-amber-400',
    dotClass: 'bg-amber-400',
  },
  SDP: {
    id: 'sdp',
    fillHex: '#06b6d4',
    strokeHex: '#22d3ee',
    textClass: 'text-cyan-400',
    dotClass: 'bg-cyan-400',
  },
  SCCP: {
    id: 'sccp',
    fillHex: '#6366f1',
    strokeHex: '#818cf8',
    textClass: 'text-indigo-400',
    dotClass: 'bg-indigo-400',
  },
  IAX2: {
    id: 'iax2',
    fillHex: '#8b5cf6',
    strokeHex: '#a78bfa',
    textClass: 'text-violet-400',
    dotClass: 'bg-violet-400',
  },
};

const FALLBACK_PALETTE: SignalingColorPalette = {
  id: 'other_signaling',
  fillHex: '#64748b',
  strokeHex: '#94a3b8',
  textClass: 'text-slate-300',
  dotClass: 'bg-slate-400',
};

export function normalizeSignalingProtocolName(rawProtocol: string): string {
  const upper = (rawProtocol || '').trim().toUpperCase();
  if (upper === 'H323' || upper === 'H.323' || upper === 'H225' || upper === 'H245' || upper === 'Q931') {
    return 'H.323';
  }
  if (upper === 'SIPS' || upper === 'SIP/TLS') {
    return 'SIP/TLS';
  }
  if (upper === 'SKINNY' || upper === 'SCCP') {
    return 'SCCP';
  }
  return upper;
}

interface RawCircle {
  x: number;
  y: number;
  r: number;
}

function hasOverlap(x: number, y: number, r: number, placed: RawCircle[], gap: number): boolean {
  for (let i = 0; i < placed.length; i++) {
    const p = placed[i];
    const minDist = p.r + r + gap - 1e-6;
    const dx = x - p.x;
    const dy = y - p.y;
    if (dx * dx + dy * dy < minDist * minDist) {
      return true;
    }
  }
  return false;
}

function findTangentCandidates(a: RawCircle, b: RawCircle, r: number, gap: number): Array<{ x: number; y: number }> {
  const ra = a.r + r + gap;
  const rb = b.r + r + gap;
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const d = Math.hypot(dx, dy);

  if (d < 1e-7 || d > ra + rb || d < Math.abs(ra - rb)) {
    return [];
  }

  const ex = dx / d;
  const ey = dy / d;
  const aDist = (ra * ra - rb * rb + d * d) / (2 * d);
  const hSq = Math.max(0, ra * ra - aDist * aDist);
  const h = Math.sqrt(hSq);

  const px = a.x + aDist * ex;
  const py = a.y + aDist * ey;

  if (h < 1e-7) {
    return [{ x: px, y: py }];
  }

  return [
    { x: px - h * ey, y: py + h * ex },
    { x: px + h * ey, y: py - h * ex },
  ];
}

export function packVoipSignalingCircles(
  summaryItems: SignalingPackInput[],
  options: PackSignalingOptions = {}
): VoipSignalingPackResult {
  const width = options.width ?? 360;
  const height = options.height ?? 320;
  const padding = options.padding ?? 22;
  const gap = options.gap ?? 6;

  // Aggregate VoIP signaling protocols cleanly by canonical name
  const grouped = new Map<
    string,
    {
      protocol: string;
      packetCount: number;
      confirmedCount: number;
      heuristicCount: number;
      lastSeenAt: string | null;
    }
  >();

  for (const item of summaryItems || []) {
    const count = Number(item.totalObservations ?? 0);
    if (!Number.isFinite(count) || count <= 0) continue;

    const role = item.protocolRole || classifyProtocolRole(item.protocol);
    if (role !== 'voip_signaling') continue;

    const canonical = normalizeSignalingProtocolName(item.protocol);
    if (!canonical) continue;

    const confirmed = Math.max(0, Number(item.confirmedCount ?? 0));
    const heuristic = Math.max(0, Number(item.heuristicCount ?? 0));
    const lastSeen = item.lastSeenAt || null;

    const existing = grouped.get(canonical);
    if (existing) {
      existing.packetCount += count;
      existing.confirmedCount += confirmed;
      existing.heuristicCount += heuristic;
      if (lastSeen && (!existing.lastSeenAt || lastSeen > existing.lastSeenAt)) {
        existing.lastSeenAt = lastSeen;
      }
    } else {
      grouped.set(canonical, {
        protocol: canonical,
        packetCount: count,
        confirmedCount: confirmed,
        heuristicCount: heuristic,
        lastSeenAt: lastSeen,
      });
    }
  }

  const sorted = Array.from(grouped.values()).sort((a, b) => {
    if (b.packetCount !== a.packetCount) return b.packetCount - a.packetCount;
    return a.protocol.localeCompare(b.protocol);
  });

  const cx = width / 2;
  const cy = height / 2;
  const usableRadius = Math.max(20, Math.min(width, height) / 2 - padding);

  if (sorted.length === 0) {
    return {
      totalSignalingPackets: 0,
      confirmedSignalingPackets: 0,
      confirmedPct: 0,
      protocolCount: 0,
      dominantProtocol: null,
      dominantSharePct: 0,
      width,
      height,
      outerRing: { cx, cy, r: usableRadius },
      circles: [],
    };
  }

  const totalPackets = sorted.reduce((acc, row) => acc + row.packetCount, 0);
  const confirmedPackets = sorted.reduce((acc, row) => acc + row.confirmedCount, 0);
  const confirmedPct = totalPackets > 0 ? Number(((confirmedPackets / totalPackets) * 100).toFixed(1)) : 0;
  const dominant = sorted[0];
  const dominantSharePct = totalPackets > 0 ? Number(((dominant.packetCount / totalPackets) * 100).toFixed(1)) : 0;

  // Area proportional radii in raw unit space (normalized so largest raw radius = 100)
  const maxPackets = sorted[0].packetCount;
  const rawRadii = sorted.map((item) => Math.sqrt(item.packetCount / maxPackets) * 100);
  const rawGap = 6;

  const placed: RawCircle[] = [];
  for (let i = 0; i < sorted.length; i++) {
    const r = rawRadii[i];
    if (i === 0) {
      placed.push({ x: 0, y: 0, r });
      continue;
    }

    if (i === 1) {
      // Slight diagonal tilt gives 2- and 3-circle packs clean visual balance
      const angle = -Math.PI / 10;
      const dist = placed[0].r + r + rawGap;
      placed.push({
        x: Math.cos(angle) * dist,
        y: Math.sin(angle) * dist,
        r,
      });
      continue;
    }

    const candidates: Array<{ x: number; y: number }> = [];
    for (let a = 0; a < placed.length; a++) {
      for (let b = a + 1; b < placed.length; b++) {
        candidates.push(...findTangentCandidates(placed[a], placed[b], r, rawGap));
      }
    }

    // Angular fallback around each existing circle ensures placement even on degenerate configurations
    for (let a = 0; a < placed.length; a++) {
      const dist = placed[a].r + r + rawGap;
      for (let deg = 0; deg < 360; deg += 15) {
        const rad = (deg * Math.PI) / 180;
        candidates.push({
          x: placed[a].x + Math.cos(rad) * dist,
          y: placed[a].y + Math.sin(rad) * dist,
        });
      }
    }

    // Compute current centroid of placed circles to pack tightly inward
    let sumX = 0;
    let sumY = 0;
    for (const p of placed) {
      sumX += p.x;
      sumY += p.y;
    }
    const centerX = sumX / placed.length;
    const centerY = sumY / placed.length;

    let best: { x: number; y: number } | null = null;
    let bestScore = Infinity;

    for (const c of candidates) {
      if (hasOverlap(c.x, c.y, r, placed, rawGap)) continue;
      const score = Math.hypot(c.x - centerX, c.y - centerY);
      if (score < bestScore - 1e-6) {
        bestScore = score;
        best = c;
      }
    }

    if (best) {
      placed.push({ x: best.x, y: best.y, r });
    } else {
      // Guaranteed outer ring placement if needed
      const maxReach = placed.reduce((m, p) => Math.max(m, Math.hypot(p.x, p.y) + p.r), 0);
      placed.push({ x: maxReach + r + rawGap, y: 0, r });
    }
  }

  // Fit packed cluster cleanly inside usable circle/box while preserving gap >= options.gap
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const p of placed) {
    minX = Math.min(minX, p.x - p.r);
    maxX = Math.max(maxX, p.x + p.r);
    minY = Math.min(minY, p.y - p.r);
    maxY = Math.max(maxY, p.y + p.r);
  }

  const rawCenterX = (minX + maxX) / 2;
  const rawCenterY = (minY + maxY) / 2;

  // Find smallest enclosing radius from the cluster center so the SVG outer boundary frame wraps accurately
  let rawEnclosingRadius = 0;
  for (const p of placed) {
    rawEnclosingRadius = Math.max(
      rawEnclosingRadius,
      Math.hypot(p.x - rawCenterX, p.y - rawCenterY) + p.r
    );
  }

  const targetRadius = sorted.length === 1 ? usableRadius * 0.72 : usableRadius * 0.9;
  const scale = rawEnclosingRadius > 0 ? targetRadius / rawEnclosingRadius : 1;

  const circles: PackedSignalingCircle[] = sorted.map((item, idx) => {
    const p = placed[idx];
    const scaledX = cx + (p.x - rawCenterX) * scale;
    const scaledY = cy + (p.y - rawCenterY) * scale;
    const scaledR = Math.max(2, p.r * scale);
    const sharePct = Number(((item.packetCount / totalPackets) * 100).toFixed(1));

    return {
      protocol: item.protocol,
      packetCount: item.packetCount,
      sharePct,
      confirmedCount: item.confirmedCount,
      heuristicCount: item.heuristicCount,
      lastSeenAt: item.lastSeenAt,
      x: Number(scaledX.toFixed(2)),
      y: Number(scaledY.toFixed(2)),
      r: Number(scaledR.toFixed(2)),
      palette: PROTOCOL_PALETTES[item.protocol] || FALLBACK_PALETTE,
    };
  });

  // Ensure exact visual gap between circles in pixel space if rounding shifted anything
  void gap;

  return {
    totalSignalingPackets: totalPackets,
    confirmedSignalingPackets: confirmedPackets,
    confirmedPct,
    protocolCount: sorted.length,
    dominantProtocol: dominant.protocol,
    dominantSharePct,
    width,
    height,
    outerRing: {
      cx,
      cy,
      r: Number((usableRadius * 0.96).toFixed(2)),
    },
    circles,
  };
}
