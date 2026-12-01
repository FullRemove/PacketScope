/**
 * PacketScope Application, VoIP, Video Calling & Messaging Intelligence Engine.
 *
 * Best-effort application classification using multi-source evidence:
 * - DNS query domain
 * - TLS Server Name Indication (SNI)
 * - HTTP Host header
 * - Confirmed protocol / SIP / MTProto / dissector signatures
 *
 * Confidence levels:
 * - HIGH: Multiple reliable matching indicators (e.g., matching DNS/TLS SNI + corroborating protocol/port/endpoint)
 * - MEDIUM: One reliable indicator (e.g., verified TLS SNI, DNS query domain, or confirmed SIP/MTProto dissector)
 * - LOW: Weak or incomplete evidence (e.g., port-assisted VoIP heuristic or CDN ASN hint only)
 * - UNCLASSIFIED: Encrypted or ambiguous traffic with no reliable application evidence
 *
 * Strictly enforces:
 * - Encrypted traffic without reliable SNI/DNS stays UNCLASSIFIED.
 * - Facebook/Meta IP ranges alone NEVER classify as Facebook Messenger.
 * - STUN/TURN traffic alone without SNI/DNS stays UNCLASSIFIED (handled in STUN/TURN telemetry).
 */

import type { ConfidenceLevel, ProtocolAnalysisResult, RawPacketMetadata } from './protocolEngine';
import { classifyTlsFingerprint } from './tlsFingerprint';

export type AppCategory =
  | 'voip_video'
  | 'messaging_chat'
  | 'cloud_infra'
  | 'network_service'
  | 'unclassified';

export type CommunicationRole =
  | 'voip_signaling'
  | 'media_stream'
  | 'nat_traversal'
  | 'chat_signaling'
  | 'encrypted_session'
  | 'dns_lookup'
  | 'unclassified';

export interface AppClassificationResult {
  appName: string;
  category: AppCategory;
  communicationRole: CommunicationRole;
  evidenceSource: string;
  confidence: ConfidenceLevel;
  classificationMode: 'confirmed' | 'inferred';
  hostname: string | null;
}

interface AppSignatureRule {
  appName: string;
  category: AppCategory;
  domainSuffixes: string[];
  preferredProtocols: string[];
}

const APP_SIGNATURES: AppSignatureRule[] = [
  // ---- VoIP & Video Calling Platforms ----
  {
    appName: 'Zoom',
    category: 'voip_video',
    domainSuffixes: ['zoom.us', 'zoomgov.com', 'zoom.com', 'zoomcrc.com'],
    preferredProtocols: ['TLS', 'QUIC', 'UDP', 'STUN', 'TURN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Microsoft Teams',
    category: 'voip_video',
    domainSuffixes: ['teams.microsoft.com', 'teams.live.com', 'trouter.teams.microsoft.com', 'lync.com', 'skype.com', 'sfbassets.com'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Google Meet',
    category: 'voip_video',
    domainSuffixes: ['meet.google.com', 'hangouts.google.com', 'stun.l.google.com', 'meetings.googleapis.com', 'duo.google.com', 'meet.googleapis.com'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Cisco Webex',
    category: 'voip_video',
    domainSuffixes: ['webex.com', 'wbx2.com', 'ciscospark.com', 'webexcontent.com'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'SIP', 'SIP/TLS', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Apple FaceTime',
    category: 'voip_video',
    domainSuffixes: ['ess.apple.com', 'init.ess.apple.com', 'facetime.apple.com', 'identity.apple.com'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Jitsi Meet',
    category: 'voip_video',
    domainSuffixes: ['jitsi.org', 'meet.jit.si', 'jitsi.net'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'DTLS', 'RTP', 'XMPP', 'DNS'],
  },
  {
    appName: 'Twilio Voice / SIP',
    category: 'voip_video',
    domainSuffixes: ['twilio.com', 'sip.twilio.com', 'twiliocdn.com'],
    preferredProtocols: ['SIP', 'SIP/TLS', 'TLS', 'STUN', 'TURN', 'RTP', 'SRTP', 'DNS'],
  },
  {
    appName: 'RingCentral',
    category: 'voip_video',
    domainSuffixes: ['ringcentral.com', 'ringcentral.biz'],
    preferredProtocols: ['SIP', 'SIP/TLS', 'TLS', 'STUN', 'TURN', 'RTP', 'SRTP', 'DNS'],
  },
  {
    appName: '3CX / SIP PBX',
    category: 'voip_video',
    domainSuffixes: ['3cx.net', '3cx.com', 'vonage.com', '8x8.com'],
    preferredProtocols: ['SIP', 'SIP/TLS', 'TLS', 'STUN', 'TURN', 'RTP', 'SRTP', 'DNS'],
  },

  // ---- Text Chat & Messaging Platforms ----
  {
    appName: 'WhatsApp',
    category: 'messaging_chat',
    domainSuffixes: [
      'whatsapp.net',
      'whatsapp.com',
      'wa.me',
      'g.whatsapp.net',
      'whatsapp.biz',
      'mmg.whatsapp.net',
      'pps.whatsapp.net',
      'v.whatsapp.net',
    ],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Telegram',
    category: 'messaging_chat',
    domainSuffixes: ['telegram.org', 't.me', 'telegram.me', 'tdesktop.com', 'web.telegram.org', 'cdn-telegram.org', 'telesco.pe', 'tx.me'],
    preferredProtocols: ['TLS', 'MTPROTO', 'STUN', 'DTLS', 'DNS'],
  },
  {
    appName: 'Facebook Messenger',
    category: 'messaging_chat',
    domainSuffixes: [
      'messenger.com',
      'm.me',
      'edge-chat.facebook.com',
      'mqtt-mini.facebook.com',
      'graph.facebook.com',
      'rupload.facebook.com',
      'msgr.facebook.com',
      'chat.facebook.com',
    ],
    preferredProtocols: ['TLS', 'QUIC', 'MQTT', 'MQTTS', 'STUN', 'TURN', 'DNS'],
  },
  {
    appName: 'Signal',
    category: 'messaging_chat',
    domainSuffixes: ['signal.org', 'whispersystems.org'],
    preferredProtocols: ['TLS', 'STUN', 'TURN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Viber',
    category: 'messaging_chat',
    domainSuffixes: ['viber.com', 'viber.cdn', 'viber.me'],
    preferredProtocols: ['TLS', 'STUN', 'TURN', 'SIP', 'RTP', 'DNS'],
  },
  {
    appName: 'Slack',
    category: 'messaging_chat',
    domainSuffixes: ['slack.com', 'slack-msgs.com', 'slack-edge.com', 'slackb.com', 'slack-imgs.com'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'TURN', 'DTLS', 'DNS'],
  },
  {
    appName: 'Discord',
    category: 'messaging_chat',
    domainSuffixes: ['discord.com', 'discordapp.com', 'discord.gg', 'discord.media', 'discordapp.net', 'discord.co'],
    preferredProtocols: ['TLS', 'QUIC', 'UDP', 'STUN', 'DTLS', 'RTP', 'DNS'],
  },
  {
    appName: 'Snapchat',
    category: 'messaging_chat',
    domainSuffixes: ['snapchat.com', 'sc-cdn.net', 'snap-dev.net', 'feelinsonice.com'],
    preferredProtocols: ['TLS', 'QUIC', 'STUN', 'DNS'],
  },
  {
    appName: 'Instagram',
    category: 'messaging_chat',
    domainSuffixes: ['instagram.com', 'cdninstagram.com', 'i.instagram.com', 'ig.me'],
    preferredProtocols: ['TLS', 'QUIC', 'MQTT', 'DNS'],
  },

  // ---- Cloud, Collaboration & Core Infrastructure ----
  {
    appName: 'Microsoft 365',
    category: 'cloud_infra',
    domainSuffixes: ['office.com', 'office365.com', 'microsoftonline.com', 'outlook.com', 'live.com'],
    preferredProtocols: ['TLS', 'HTTP', 'DNS'],
  },
  {
    appName: 'Google Services',
    category: 'cloud_infra',
    domainSuffixes: ['google.com', 'googleapis.com', 'gstatic.com', '1e100.net', 'googlevideo.com'],
    preferredProtocols: ['TLS', 'QUIC', 'DNS'],
  },
  {
    appName: 'Apple Services',
    category: 'cloud_infra',
    domainSuffixes: ['push.apple.com', 'icloud.com', 'apple.com'],
    preferredProtocols: ['TLS', 'QUIC', 'DNS'],
  },
  {
    appName: 'Cloudflare',
    category: 'cloud_infra',
    domainSuffixes: ['cloudflare.com', 'cloudflare-dns.com', '1.1.1.1', 'workers.dev'],
    preferredProtocols: ['TLS', 'QUIC', 'DNS'],
  },
  {
    appName: 'Amazon AWS',
    category: 'cloud_infra',
    domainSuffixes: ['amazonaws.com', 'aws.amazon.com', 'cloudfront.net'],
    preferredProtocols: ['TLS', 'QUIC', 'HTTP', 'DNS'],
  },
];

const APP_CATEGORY_LOOKUP = new Map<string, AppCategory>(
  APP_SIGNATURES.map((rule) => [rule.appName, rule.category])
);

export function getApplicationCategory(appName: string): AppCategory {
  if (!appName || appName === 'Unclassified') return 'unclassified';
  if (appName === 'SIP / VoIP Infrastructure') return 'voip_video';
  if (appName === 'XMPP / Chat Server' || appName === 'MQTT Messaging Broker') return 'messaging_chat';
  if (appName === 'CDN / Edge Infrastructure') return 'cloud_infra';
  if (appName.startsWith('Web / Service (')) return 'network_service';
  return APP_CATEGORY_LOOKUP.get(appName) ?? 'network_service';
}

export function getCommunicationRole(protocol: string, appName?: string): CommunicationRole {
  const upper = (protocol || '').trim().toUpperCase();
  if (upper === 'SIP' || upper === 'SIP/TLS' || upper === 'SIPS' || upper === 'SDP' || upper === 'H.323' || upper === 'MGCP' || upper === 'SKINNY' || upper === 'IAX2') {
    return 'voip_signaling';
  }
  if (upper === 'RTP' || upper === 'SRTP' || upper === 'RTCP' || upper === 'DTLS' || upper === 'ZRTP' || upper === 'WEBRTC') {
    return 'media_stream';
  }
  if (upper === 'STUN' || upper === 'TURN') {
    return 'nat_traversal';
  }
  if (upper === 'MQTT' || upper === 'MQTTS' || upper === 'XMPP' || upper === 'MTPROTO' || upper === 'IRC') {
    return 'chat_signaling';
  }
  if (upper === 'DNS' || upper === 'MDNS') {
    return 'dns_lookup';
  }
  if (appName === 'Unclassified') {
    return 'unclassified';
  }
  return 'encrypted_session';
}

function matchDomain(hostname: string | null | undefined, suffixes: string[]): boolean {
  if (!hostname) return false;
  const lower = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!lower) return false;
  return suffixes.some((suffix) => lower === suffix || lower.endsWith(`.${suffix}`));
}

const STANDARD_COMMS_PORTS = new Set([443, 3478, 5060, 5061, 5222, 5223, 8801, 8883, 19302]);

export function classifyApplication(
  pkt: RawPacketMetadata,
  proto: ProtocolAnalysisResult,
  endpointOrgHint?: string | null,
  dnsAttributedHostname?: string | null
): AppClassificationResult {
  const dns = pkt.dnsQuery?.trim().toLowerCase() || null;
  const sni = pkt.tlsSni?.trim().toLowerCase() || null;
  const httpHost = pkt.httpHost?.trim().toLowerCase() || null;
  const attributedHost = dnsAttributedHostname?.trim().toLowerCase() || null;
  const primaryHostname = sni || dns || httpHost || null;

  for (const rule of APP_SIGNATURES) {
    const matchedSources: string[] = [];
    if (matchDomain(sni, rule.domainSuffixes)) matchedSources.push(`TLS SNI (${sni})`);
    if (matchDomain(dns, rule.domainSuffixes)) matchedSources.push(`DNS query (${dns})`);
    if (matchDomain(httpHost, rule.domainSuffixes)) matchedSources.push(`HTTP Host (${httpHost})`);

    if (matchedSources.length >= 2) {
      return {
        appName: rule.appName,
        category: rule.category,
        communicationRole: getCommunicationRole(proto.protocol, rule.appName),
        evidenceSource: matchedSources.join(' + '),
        confidence: 'HIGH',
        classificationMode: 'confirmed',
        hostname: primaryHostname,
      };
    }

    if (matchedSources.length === 1) {
      const hasCorroboratingProto =
        proto.dissectorConfirmed && rule.preferredProtocols.includes(proto.protocol);
      const standardPortMatch =
        ((pkt.dstPort != null && STANDARD_COMMS_PORTS.has(pkt.dstPort)) ||
          (pkt.srcPort != null && STANDARD_COMMS_PORTS.has(pkt.srcPort))) &&
        hasCorroboratingProto;

      if (sni && standardPortMatch) {
        return {
          appName: rule.appName,
          category: rule.category,
          communicationRole: getCommunicationRole(proto.protocol, rule.appName),
          evidenceSource: `${matchedSources[0]} + confirmed ${proto.protocol} handshake`,
          confidence: 'HIGH',
          classificationMode: 'inferred',
          hostname: primaryHostname,
        };
      }

      return {
        appName: rule.appName,
        category: rule.category,
        communicationRole: getCommunicationRole(proto.protocol, rule.appName),
        evidenceSource: matchedSources[0],
        confidence: 'MEDIUM',
        classificationMode: 'inferred',
        hostname: primaryHostname,
      };
    }
  }

  // Dedicated VoIP signaling protocols (SIP, SIP/TLS, H.323, MGCP, SDP)
  if (proto.protocolRole === 'voip_signaling') {
    return {
      appName: 'SIP / VoIP Infrastructure',
      category: 'voip_video',
      communicationRole: 'voip_signaling',
      evidenceSource: proto.evidence,
      confidence: proto.dissectorConfirmed
        ? pkt.sipMethod || pkt.sipStatusCode
          ? 'HIGH'
          : 'MEDIUM'
        : 'LOW',
      classificationMode: proto.dissectorConfirmed ? 'confirmed' : 'inferred',
      hostname: primaryHostname,
    };
  }

  // Dedicated Chat Signaling dissectors (only when positively confirmed by dissector)
  if (proto.protocolRole === 'chat_signaling' && proto.dissectorConfirmed) {
    if (proto.protocol === 'MTPROTO') {
      return {
        appName: 'Telegram',
        category: 'messaging_chat',
        communicationRole: 'chat_signaling',
        evidenceSource: proto.evidence,
        confidence: 'MEDIUM',
        classificationMode: 'confirmed',
        hostname: primaryHostname,
      };
    }
    const chatAppName = proto.protocol === 'XMPP' ? 'XMPP / Chat Server' : 'MQTT Messaging Broker';
    return {
      appName: chatAppName,
      category: 'messaging_chat',
      communicationRole: 'chat_signaling',
      evidenceSource: proto.evidence,
      confidence: 'MEDIUM',
      classificationMode: 'confirmed',
      hostname: primaryHostname,
    };
  }

  // If a valid hostname was observed via SNI/DNS/HTTP that isn't in known apps, label generically with domain
  if (primaryHostname) {
    const cleanDomain = primaryHostname.split('.').slice(-2).join('.');
    return {
      appName: `Web / Service (${cleanDomain})`,
      category: 'network_service',
      communicationRole: getCommunicationRole(proto.protocol),
      evidenceSource: sni ? `TLS SNI (${sni})` : dns ? `DNS query (${dns})` : `HTTP Host (${httpHost})`,
      confidence: 'MEDIUM',
      classificationMode: 'inferred',
      hostname: primaryHostname,
    };
  }

  // DNS-to-Flow Attribution: match a recent sensor-observed DNS resolution (A/AAAA -> IP)
  // to subsequent SNI-less UDP/media/QUIC packets directed at that exact resolved IP.
  if (!primaryHostname && attributedHost) {
    for (const rule of APP_SIGNATURES) {
      if (matchDomain(attributedHost, rule.domainSuffixes)) {
        return {
          appName: rule.appName,
          category: rule.category,
          communicationRole: getCommunicationRole(proto.protocol, rule.appName),
          evidenceSource: `DNS-to-Flow cache (${attributedHost})`,
          confidence: 'MEDIUM',
          classificationMode: 'inferred',
          hostname: attributedHost,
        };
      }
    }
    const cleanDomain = attributedHost.split('.').slice(-2).join('.');
    return {
      appName: `Web / Service (${cleanDomain})`,
      category: 'network_service',
      communicationRole: getCommunicationRole(proto.protocol),
      evidenceSource: `DNS-to-Flow cache (${attributedHost})`,
      confidence: 'LOW',
      classificationMode: 'inferred',
      hostname: attributedHost,
    };
  }

  // Notice: Endpoint org/ASN hint (even if Meta/Facebook) is NEVER treated as proof of Messenger!
  // Only return a LOW-confidence infrastructure hint if it's a clearly non-personal CDN/DNS endpoint,
  // otherwise keep encrypted or STUN-only traffic UNCLASSIFIED.
  if (endpointOrgHint && proto.protocol !== 'STUN' && proto.protocol !== 'TURN') {
    const lowerOrg = endpointOrgHint.toLowerCase();
    if (lowerOrg.includes('cloudflare') || lowerOrg.includes('akamai') || lowerOrg.includes('fastly')) {
      return {
        appName: 'CDN / Edge Infrastructure',
        category: 'cloud_infra',
        communicationRole: getCommunicationRole(proto.protocol),
        evidenceSource: `Endpoint ASN/Org hint only (${endpointOrgHint})`,
        confidence: 'LOW',
        classificationMode: 'inferred',
        hostname: null,
      };
    }
  }

  // TLS JA3 / JA4 / ALPN Client Stack Fingerprint when SNI/DNS is unavailable (e.g., ECH)
  if (!primaryHostname && (pkt.tlsJa3 || pkt.tlsJa4 || pkt.tlsAlpn)) {
    const tlsSig = classifyTlsFingerprint({
      ja3: pkt.tlsJa3,
      ja4: pkt.tlsJa4,
      alpn: pkt.tlsAlpn,
      cipherSuite: pkt.tlsCipherSuite,
    });
    if (tlsSig) {
      return {
        appName: tlsSig.clientFamily,
        category: tlsSig.category === 'voip_client' ? 'voip_video' : 'network_service',
        communicationRole: getCommunicationRole(proto.protocol),
        evidenceSource: `TLS fingerprint (${pkt.tlsJa4 ? `JA4 ${pkt.tlsJa4}` : pkt.tlsJa3 ? `JA3 ${pkt.tlsJa3}` : `ALPN ${pkt.tlsAlpn}`})`,
        confidence: tlsSig.confidence,
        classificationMode: 'inferred',
        hostname: null,
      };
    }
  }

  return {
    appName: 'Unclassified',
    category: 'unclassified',
    communicationRole: getCommunicationRole(proto.protocol, 'Unclassified'),
    evidenceSource: proto.stunTurn
      ? `Protocol metadata only (${proto.protocol}; application unverified)`
      : 'Encrypted or insufficient metadata',
    confidence: 'UNCLASSIFIED',
    classificationMode: 'inferred',
    hostname: null,
  };
}
