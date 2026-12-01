/**
 * PacketScope Network Protocol, VoIP & STUN/TURN Intelligence Engine.
 *
 * Strictly distinguishes:
 * 1. Confirmed protocol dissection (from TShark dissector fields / protocol headers)
 * 2. Suspected WebRTC / realtime media flows (e.g., DTLS/SRTP/RTP/RTCP indicators)
 * 3. Port-assisted heuristics (explicitly flagged dissectorConfirmed: false)
 * 4. Unclassified UDP/TCP flows
 *
 * NEVER infers STUN solely from arbitrary UDP traffic or well-known port numbers alone.
 * NEVER collects packet payloads, call audio/video, SIP URIs, or chat message text.
 */

export type TransportProtocol = 'TCP' | 'UDP' | 'ICMP' | 'OTHER';

export type ConfidenceLevel = 'HIGH' | 'MEDIUM' | 'LOW' | 'UNCLASSIFIED';

export type ProtocolRole =
  | 'voip_signaling'
  | 'media_transport'
  | 'nat_traversal'
  | 'chat_signaling'
  | 'encrypted_transport'
  | 'network_control';

export type StunTurnCategory =
  | 'confirmed_stun'
  | 'confirmed_turn'
  | 'suspected_webrtc'
  | 'unclassified_udp';

import { describeRtpPayloadType, sanitizeRtpSsrc } from './rtpCodecs';

export interface RawPacketMetadata {
  eventUid?: string;
  observedAt: string;
  srcIp: string;
  dstIp: string;
  srcPort?: number | null;
  dstPort?: number | null;
  transport: string;
  dissectorProtocol?: string | null; // TShark _ws.col.Protocol
  packetLength: number;
  dnsQuery?: string | null;
  dnsAnswers?: string[] | null;   // Resolved A/AAAA IPs from DNS responses (for DNS-to-flow attribution)
  tlsSni?: string | null;
  tlsAlpn?: string | null;        // ALPN token e.g. h3, h2, http/1.1
  tlsJa3?: string | null;         // MD5 JA3 ClientHello fingerprint
  tlsJa4?: string | null;         // JA4 ClientHello fingerprint
  tlsCipherSuite?: string | null; // Selected or offered TLS cipher suite
  tlsVersion?: string | null;     // TLS handshake version label
  httpHost?: string | null;
  stunType?: string | null;       // TShark stun.type (e.g. 0x0001, 0x0101, 0x0003)
  stunClass?: string | null;      // TShark stun.type.class or parsed
  stunMethod?: string | null;     // TShark stun.type.method or parsed
  stunAttributes?: string | null; // Comma-separated attribute type names ONLY (no payloads)
  sipMethod?: string | null;      // Safe header token only (e.g. INVITE, REGISTER, BYE)
  sipStatusCode?: string | null;  // Safe 3-digit status code only (e.g. 200, 180, 401)
  sdpMedia?: string | null;       // Safe media types only (e.g. audio, video)
  sipCallIdHash?: string | null;  // Locally SHA-256 hashed SIP Call-ID prefix (zero PII)
  dtlsHandshake?: boolean;
  rtpDetected?: boolean;
  rtpSeq?: number | null;         // RTP sequence number (0..65535)
  rtpSsrc?: string | null;        // RTP synchronization source hex ID
  rtpPayloadType?: number | null; // RTP payload type codec ID (0..127)
}

export interface ProtocolAnalysisResult {
  transport: TransportProtocol;
  protocol: string;
  protocolRole: ProtocolRole;
  dissectorConfirmed: boolean;
  evidence: string;
  stunTurn?: {
    category: StunTurnCategory;
    messageType: string;
    stunMethod: string | null;
    stunClass: string | null;
    attributesMeta: string | null;
    positivelyDecoded: boolean;
    confidence: ConfidenceLevel;
    evidence: string;
  };
}

const STUN_METHOD_MAP: Record<number, { name: string; isTurn: boolean }> = {
  0x001: { name: 'Binding', isTurn: false },
  0x002: { name: 'SharedSecret', isTurn: false },
  0x003: { name: 'Allocate', isTurn: true },
  0x004: { name: 'Refresh', isTurn: true },
  0x006: { name: 'Send', isTurn: true },
  0x007: { name: 'Data', isTurn: true },
  0x008: { name: 'CreatePermission', isTurn: true },
  0x009: { name: 'ChannelBind', isTurn: true },
  0x00a: { name: 'Connect', isTurn: true },
  0x00b: { name: 'ConnectionBind', isTurn: true },
  0x00c: { name: 'ConnectionAttempt', isTurn: true },
};

const STUN_CLASS_MAP: Record<number, string> = {
  0b00: 'Request',
  0b01: 'Indication',
  0b10: 'Success Response',
  0b11: 'Error Response',
};

const ALLOWED_SIP_METHODS = new Set([
  'INVITE',
  'ACK',
  'BYE',
  'CANCEL',
  'OPTIONS',
  'REGISTER',
  'PRACK',
  'SUBSCRIBE',
  'NOTIFY',
  'PUBLISH',
  'INFO',
  'REFER',
  'MESSAGE',
  'UPDATE',
]);

function sanitizeSipMethod(raw?: string | null): string | null {
  if (!raw) return null;
  const upper = raw.trim().toUpperCase().replace(/[^A-Z]/g, '');
  if (!upper) return null;
  return ALLOWED_SIP_METHODS.has(upper) ? upper : upper.slice(0, 16);
}

function sanitizeSipStatusCode(raw?: string | null): string | null {
  if (!raw) return null;
  const match = raw.trim().match(/\b([1-6]\d{2})\b/);
  return match ? match[1] : null;
}

export function classifyProtocolRole(protocol: string): ProtocolRole {
  const upper = (protocol || '').trim().toUpperCase();
  if (upper === 'STUN' || upper === 'TURN') return 'nat_traversal';
  if (
    upper === 'SIP' ||
    upper === 'SIP/TLS' ||
    upper === 'SIPS' ||
    upper === 'SDP' ||
    upper === 'H.323' ||
    upper === 'H323' ||
    upper === 'H225' ||
    upper === 'H245' ||
    upper === 'Q931' ||
    upper === 'MGCP' ||
    upper === 'SCCP' ||
    upper === 'SKINNY' ||
    upper === 'IAX2'
  ) {
    return 'voip_signaling';
  }
  if (
    upper === 'RTP' ||
    upper === 'SRTP' ||
    upper === 'RTCP' ||
    upper === 'DTLS' ||
    upper.startsWith('DTLS') ||
    upper === 'ZRTP' ||
    upper === 'WEBRTC'
  ) {
    return 'media_transport';
  }
  if (upper === 'MQTT' || upper === 'MQTTS' || upper === 'XMPP' || upper === 'MTPROTO' || upper === 'IRC') {
    return 'chat_signaling';
  }
  if (upper === 'DNS' || upper === 'MDNS' || upper === 'SSDP' || upper === 'DHCP' || upper === 'ICMP' || upper === 'ICMPV6') {
    return 'network_control';
  }
  return 'encrypted_transport';
}

/**
 * Decodes an RFC 5389 / RFC 5766 16-bit STUN/TURN message type (e.g. "0x0001", "0x0101", "0x0003").
 * Bits C1 (bit 8) and C0 (bit 4) encode class; remaining 12 bits encode method.
 */
export function decodeStunMessageType(rawType?: string | null): {
  method: string;
  msgClass: string;
  messageType: string;
  isTurn: boolean;
} | null {
  if (!rawType) return null;
  const trimmed = rawType.trim();
  let val: number;
  if (trimmed.startsWith('0x') || trimmed.startsWith('0X')) {
    val = parseInt(trimmed, 16);
  } else if (/^\d+$/.test(trimmed)) {
    val = parseInt(trimmed, 10);
  } else {
    return null;
  }

  if (Number.isNaN(val) || val < 0 || val > 0x3fff) return null;

  const c0 = (val >> 4) & 1;
  const c1 = (val >> 8) & 1;
  const classCode = (c1 << 1) | c0;

  const methodBits =
    (val & 0x000f) |
    ((val & 0x00e0) >> 1) |
    ((val & 0x3e00) >> 2);

  const methodInfo = STUN_METHOD_MAP[methodBits];
  if (!methodInfo) return null;

  const msgClass = STUN_CLASS_MAP[classCode] ?? 'Unknown';
  const label = `${methodInfo.isTurn ? 'TURN ' : 'STUN '}${methodInfo.name} ${msgClass}`;

  return {
    method: methodInfo.name,
    msgClass,
    messageType: label,
    isTurn: methodInfo.isTurn,
  };
}

function normalizeTransport(raw: string): TransportProtocol {
  const upper = (raw || '').trim().toUpperCase();
  if (upper === 'TCP' || upper.includes('TCP')) return 'TCP';
  if (upper === 'UDP' || upper.includes('UDP')) return 'UDP';
  if (upper === 'ICMP' || upper === 'ICMPV6' || upper.includes('ICMP')) return 'ICMP';
  return 'OTHER';
}

function sanitizeAttributeNames(rawAttrs?: string | null): string | null {
  if (!rawAttrs) return null;
  // Strip any values; retain attribute metadata names/codes only
  const cleaned = rawAttrs
    .split(',')
    .map((s) => s.trim().replace(/[^a-zA-Z0-9_\- ]/g, ''))
    .filter((s) => s.length > 0)
    .slice(0, 12);
  return cleaned.length > 0 ? cleaned.join(', ') : null;
}

export function analyzeProtocol(pkt: RawPacketMetadata): ProtocolAnalysisResult {
  const transport = normalizeTransport(pkt.transport);
  const dissector = (pkt.dissectorProtocol || '').trim().toUpperCase();
  const srcPort = pkt.srcPort ?? 0;
  const dstPort = pkt.dstPort ?? 0;

  // 1. Confirmed STUN / TURN dissection (TShark dissector confirmed or valid STUN message type)
  const decodedStun = decodeStunMessageType(pkt.stunType);
  const dissectorIsStunOrTurn =
    dissector === 'STUN' ||
    dissector === 'TURN' ||
    dissector === 'CLASSICSTUN' ||
    dissector.includes('STUN');

  if (decodedStun || dissectorIsStunOrTurn) {
    const isTurn =
      decodedStun?.isTurn ||
      dissector === 'TURN' ||
      (pkt.stunMethod ? ['allocate', 'refresh', 'createpermission', 'channelbind', 'send', 'data'].includes(pkt.stunMethod.toLowerCase()) : false);

    const stunMethod = decodedStun?.method || pkt.stunMethod || (isTurn ? 'Allocate' : 'Binding');
    const stunClass = decodedStun?.msgClass || pkt.stunClass || 'Message';
    const messageType =
      decodedStun?.messageType ||
      `${isTurn ? 'TURN' : 'STUN'} ${stunMethod} ${stunClass}`.trim();

    const category: StunTurnCategory = isTurn ? 'confirmed_turn' : 'confirmed_stun';
    const protocol = isTurn ? 'TURN' : 'STUN';
    const attrsMeta = sanitizeAttributeNames(pkt.stunAttributes);

    return {
      transport,
      protocol,
      protocolRole: 'nat_traversal',
      dissectorConfirmed: true,
      evidence: decodedStun
        ? `TShark STUN/TURN dissector (${pkt.stunType} -> ${messageType})`
        : `TShark dissector confirmed ${protocol}`,
      stunTurn: {
        category,
        messageType,
        stunMethod,
        stunClass,
        attributesMeta: attrsMeta,
        positivelyDecoded: true,
        confidence: 'HIGH',
        evidence: decodedStun
          ? `Decoded RFC 5389/5766 message type ${pkt.stunType} (${messageType})`
          : `Confirmed by TShark ${dissector} dissector`,
      },
    };
  }

  // 2. VoIP Signaling: SIP, SIP/TLS, SDP, H.323, MGCP, Skinny/SCCP, IAX2
  const sipMethod = sanitizeSipMethod(pkt.sipMethod);
  const sipStatusCode = sanitizeSipStatusCode(pkt.sipStatusCode);
  const dissectorIsSip = dissector === 'SIP' || dissector === 'SIPS' || dissector.includes('SIP/SDP');

  if (dissectorIsSip || sipMethod || sipStatusCode) {
    const isTlsSip = dissector === 'SIPS' || (transport === 'TCP' && (srcPort === 5061 || dstPort === 5061));
    const protocol = isTlsSip ? 'SIP/TLS' : 'SIP';
    const detail = sipMethod ? `method ${sipMethod}` : sipStatusCode ? `status ${sipStatusCode}` : 'dissector';
    const sdpTag = pkt.sdpMedia ? ` · SDP ${pkt.sdpMedia.trim()}` : '';
    return {
      transport,
      protocol,
      protocolRole: 'voip_signaling',
      dissectorConfirmed: true,
      evidence: `TShark ${protocol} signaling (${detail}${sdpTag})`,
    };
  }

  if (
    dissector === 'SDP' ||
    dissector === 'H.323' ||
    dissector === 'H323' ||
    dissector === 'H225' ||
    dissector === 'H245' ||
    dissector === 'Q931' ||
    dissector === 'MGCP' ||
    dissector === 'SKINNY' ||
    dissector === 'SCCP' ||
    dissector === 'IAX2'
  ) {
    const label =
      dissector === 'H.323' || dissector === 'H323' || dissector === 'H225' || dissector === 'H245' || dissector === 'Q931'
        ? 'H.323'
        : dissector === 'SKINNY' || dissector === 'SCCP'
        ? 'SCCP'
        : dissector;
    return {
      transport,
      protocol: label,
      protocolRole: 'voip_signaling',
      dissectorConfirmed: true,
      evidence: `TShark VoIP signaling dissector (${dissector})`,
    };
  }

  // Port-assisted SIP/TLS heuristic ONLY when standard SIP signaling ports are observed without conflicting SNI
  if (!pkt.tlsSni && !pkt.dnsQuery && (srcPort === 5060 || dstPort === 5060 || (transport === 'TCP' && (srcPort === 5061 || dstPort === 5061)))) {
    const isPort5061 = srcPort === 5061 || dstPort === 5061;
    const protocol = isPort5061 ? 'SIP/TLS' : 'SIP';
    return {
      transport,
      protocol,
      protocolRole: 'voip_signaling',
      dissectorConfirmed: false,
      evidence: `Port-assisted VoIP signaling heuristic (${transport} port ${isPort5061 ? 5061 : 5060})`,
    };
  }

  // 3. Confirmed DNS
  if (dissector === 'DNS' || (pkt.dnsQuery && pkt.dnsQuery.trim().length > 0)) {
    return {
      transport,
      protocol: 'DNS',
      protocolRole: 'network_control',
      dissectorConfirmed: dissector === 'DNS' || Boolean(pkt.dnsQuery),
      evidence: pkt.dnsQuery
        ? `DNS dissector query (${pkt.dnsQuery.trim()})`
        : 'TShark DNS dissector',
    };
  }

  // 4. Confirmed mDNS
  if (dissector === 'MDNS' || (transport === 'UDP' && (srcPort === 5353 || dstPort === 5353))) {
    return {
      transport,
      protocol: 'mDNS',
      protocolRole: 'network_control',
      dissectorConfirmed: dissector === 'MDNS',
      evidence: dissector === 'MDNS' ? 'TShark mDNS dissector' : 'UDP port 5353 multicast DNS',
    };
  }

  // 5. Confirmed SSDP
  if (dissector === 'SSDP' || (transport === 'UDP' && (srcPort === 1900 || dstPort === 1900))) {
    return {
      transport,
      protocol: 'SSDP',
      protocolRole: 'network_control',
      dissectorConfirmed: dissector === 'SSDP',
      evidence: dissector === 'SSDP' ? 'TShark SSDP dissector' : 'UDP port 1900 SSDP discovery',
    };
  }

  // 6. Confirmed DHCP
  if (
    dissector === 'DHCP' ||
    dissector === 'BOOTP' ||
    (transport === 'UDP' && ((srcPort === 67 && dstPort === 68) || (srcPort === 68 && dstPort === 67)))
  ) {
    return {
      transport,
      protocol: 'DHCP',
      protocolRole: 'network_control',
      dissectorConfirmed: dissector === 'DHCP' || dissector === 'BOOTP',
      evidence: dissector === 'DHCP' || dissector === 'BOOTP' ? `TShark ${dissector} dissector` : 'UDP ports 67/68 DHCP',
    };
  }

  // 7. Chat & Messaging Signaling Protocols (MQTT, XMPP, MTProto, IRC)
  if (
    dissector === 'MQTT' ||
    dissector === 'MQTTS' ||
    dissector === 'XMPP' ||
    dissector === 'JABBER' ||
    dissector === 'MTPROTO' ||
    dissector === 'IRC'
  ) {
    const label = dissector === 'JABBER' ? 'XMPP' : dissector;
    return {
      transport,
      protocol: label,
      protocolRole: 'chat_signaling',
      dissectorConfirmed: true,
      evidence: `TShark chat/messaging signaling dissector (${dissector})`,
    };
  }

  if (
    transport === 'TCP' &&
    !pkt.tlsSni &&
    (srcPort === 5222 || dstPort === 5222 || srcPort === 5223 || dstPort === 5223 || srcPort === 8883 || dstPort === 8883 || srcPort === 1883 || dstPort === 1883)
  ) {
    const isXmpp = srcPort === 5222 || dstPort === 5222 || srcPort === 5223 || dstPort === 5223;
    const label = isXmpp ? 'XMPP' : (srcPort === 8883 || dstPort === 8883 ? 'MQTTS' : 'MQTT');
    return {
      transport: 'TCP',
      protocol: label,
      protocolRole: 'chat_signaling',
      dissectorConfirmed: false,
      evidence: `Port-assisted messaging signaling heuristic (TCP port ${isXmpp ? '5222/5223' : '1883/8883'})`,
    };
  }

  // 8. Confirmed QUIC
  if (dissector === 'QUIC' || dissector.includes('QUIC')) {
    const alpn = pkt.tlsAlpn?.trim() ? ` · ALPN ${pkt.tlsAlpn.trim()}` : '';
    return {
      transport: 'UDP',
      protocol: 'QUIC',
      protocolRole: 'encrypted_transport',
      dissectorConfirmed: true,
      evidence: pkt.tlsSni ? `TShark QUIC dissector (SNI: ${pkt.tlsSni}${alpn})` : `TShark QUIC dissector${alpn}`,
    };
  }

  // 9. DTLS / RTP / SRTP / RTCP / WebRTC media indicators (suspected WebRTC/VoIP media, NOT labeled confirmed STUN)
  const hasRtpFields =
    Boolean(pkt.rtpDetected) ||
    typeof pkt.rtpSeq === 'number' ||
    Boolean(sanitizeRtpSsrc(pkt.rtpSsrc));

  if (
    dissector.startsWith('DTLS') ||
    dissector === 'RTP' ||
    dissector === 'SRTP' ||
    dissector === 'RTCP' ||
    dissector === 'ZRTP' ||
    dissector === 'WEBRTC' ||
    pkt.dtlsHandshake ||
    hasRtpFields
  ) {
    const protoLabel = dissector.startsWith('DTLS')
      ? 'DTLS'
      : dissector || (hasRtpFields ? 'RTP' : 'DTLS');
    const codecLabel = describeRtpPayloadType(pkt.rtpPayloadType);
    const ssrc = sanitizeRtpSsrc(pkt.rtpSsrc);
    const mediaMeta = [codecLabel, ssrc ? `SSRC ${ssrc}` : null].filter(Boolean).join(' · ');
    return {
      transport,
      protocol: protoLabel,
      protocolRole: 'media_transport',
      dissectorConfirmed: Boolean(dissector) || hasRtpFields || Boolean(pkt.dtlsHandshake),
      evidence: mediaMeta
        ? `Realtime VoIP/WebRTC media (${protoLabel}: ${mediaMeta})`
        : `Realtime VoIP/WebRTC media or handshake indicator (${protoLabel})`,
      stunTurn: {
        category: 'suspected_webrtc',
        messageType: `Realtime Media (${protoLabel})`,
        stunMethod: null,
        stunClass: null,
        attributesMeta: mediaMeta || null,
        positivelyDecoded: false,
        confidence: 'MEDIUM',
        evidence: `Observed ${protoLabel} media/DTLS transport without confirmed STUN header`,
      },
    };
  }

  // 10. Confirmed TLS
  if (
    dissector.startsWith('TLS') ||
    dissector === 'SSL' ||
    (pkt.tlsSni && pkt.tlsSni.trim().length > 0) ||
    (pkt.tlsJa3 && pkt.tlsJa3.trim().length > 0) ||
    (pkt.tlsJa4 && pkt.tlsJa4.trim().length > 0)
  ) {
    const alpn = pkt.tlsAlpn?.trim() ? ` · ALPN ${pkt.tlsAlpn.trim()}` : '';
    const fpTag = pkt.tlsJa4?.trim()
      ? ` · JA4 ${pkt.tlsJa4.trim().slice(0, 18)}`
      : pkt.tlsJa3?.trim()
      ? ` · JA3 ${pkt.tlsJa3.trim().slice(0, 12)}`
      : '';
    return {
      transport,
      protocol: 'TLS',
      protocolRole: 'encrypted_transport',
      dissectorConfirmed: dissector.startsWith('TLS') || Boolean(pkt.tlsSni) || Boolean(pkt.tlsJa3) || Boolean(pkt.tlsJa4),
      evidence: pkt.tlsSni
        ? `TLS ClientHello SNI (${pkt.tlsSni.trim()}${alpn}${fpTag})`
        : `TShark ${dissector || 'TLS'} dissector${alpn}${fpTag}`,
    };
  }

  // 11. HTTP metadata when visible
  if (dissector === 'HTTP' || (pkt.httpHost && pkt.httpHost.trim().length > 0)) {
    return {
      transport,
      protocol: 'HTTP',
      protocolRole: 'encrypted_transport',
      dissectorConfirmed: dissector === 'HTTP' || Boolean(pkt.httpHost),
      evidence: pkt.httpHost ? `HTTP Host header (${pkt.httpHost.trim()})` : 'TShark HTTP dissector',
    };
  }

  // 12. ICMP
  if (transport === 'ICMP' || dissector === 'ICMP' || dissector === 'ICMPV6') {
    return {
      transport: 'ICMP',
      protocol: dissector === 'ICMPV6' ? 'ICMPv6' : 'ICMP',
      protocolRole: 'network_control',
      dissectorConfirmed: true,
      evidence: `TShark ${dissector || 'ICMP'} dissector`,
    };
  }

  // 13. Generic UDP — NEVER infer STUN solely from arbitrary UDP or port 3478!
  if (transport === 'UDP') {
    const highEphemeral = srcPort >= 1024 && dstPort >= 1024;
    return {
      transport: 'UDP',
      protocol: dissector && dissector !== 'UDP' ? dissector : 'UDP',
      protocolRole: 'encrypted_transport',
      dissectorConfirmed: dissector === 'UDP',
      evidence: dissector && dissector !== 'UDP' ? `TShark ${dissector} over UDP` : 'Generic UDP datagram (no STUN/TURN dissection)',
      stunTurn: highEphemeral && !pkt.dnsQuery && !pkt.tlsSni
        ? {
            category: 'unclassified_udp',
            messageType: 'Unclassified High-Port UDP',
            stunMethod: null,
            stunClass: null,
            attributesMeta: null,
            positivelyDecoded: false,
            confidence: 'UNCLASSIFIED',
            evidence: 'Unclassified bidirectional/ephemeral UDP flow; STUN not decoded',
          }
        : undefined,
    };
  }

  // 14. Generic TCP / Other
  return {
    transport,
    protocol: dissector || transport,
    protocolRole: 'encrypted_transport',
    dissectorConfirmed: Boolean(dissector),
    evidence: dissector ? `TShark ${dissector} over ${transport}` : `${transport} transport segment`,
  };
}
