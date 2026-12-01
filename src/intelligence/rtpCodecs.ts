const STATIC_RTP_PAYLOAD_TYPES: Record<number, string> = {
  0: 'G.711 PCMU',
  3: 'GSM',
  4: 'G.723',
  8: 'G.711 PCMA',
  9: 'G.722',
  13: 'Comfort Noise',
  14: 'MPEG Audio',
  18: 'G.729',
  26: 'JPEG Video',
  31: 'H.261 Video',
  32: 'MPV Video',
  33: 'MP2T',
  34: 'H.263 Video',
};

export function describeRtpPayloadType(pt?: number | null): string | null {
  if (typeof pt !== 'number' || !Number.isInteger(pt) || pt < 0 || pt > 127) {
    return null;
  }
  if (STATIC_RTP_PAYLOAD_TYPES[pt]) {
    return STATIC_RTP_PAYLOAD_TYPES[pt];
  }
  if (pt === 111 || pt === 109) {
    return 'Opus / WebRTC';
  }
  if (pt >= 96 && pt <= 127) {
    return `Dynamic WebRTC (PT ${pt})`;
  }
  return `RTP PT ${pt}`;
}

export function sanitizeRtpSsrc(raw?: string | null): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) return null;
  if (/^0x[0-9a-f]{1,8}$/.test(trimmed)) return trimmed;
  if (/^[0-9a-f]{1,8}$/.test(trimmed)) return `0x${trimmed}`;
  if (/^\d{1,10}$/.test(trimmed)) {
    const num = Number(trimmed);
    if (Number.isInteger(num) && num >= 0 && num <= 0xffffffff) {
      return `0x${num.toString(16)}`;
    }
  }
  return null;
}
