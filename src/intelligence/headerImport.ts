/**
 * Header-Only Multi-Format Capture Importer (.pcap, .pcapng, Suricata eve.json, Zeek logs).
 *
 * Strictly extracts packet header / flow / signaling / TLS handshake metadata ONLY.
 * Packet application payloads, message contents, credentials, and media bytes are NEVER stored.
 */

import crypto from 'node:crypto';
import type { RawPacketMetadata } from './protocolEngine';

export type ImportCaptureFormat = 'pcap' | 'pcapng' | 'suricata_eve' | 'zeek_log' | 'packetscope_queue';

export interface ParsedCaptureImport {
  format: ImportCaptureFormat;
  events: RawPacketMetadata[];
  skippedRecords: number;
}

const TLS_GREASE_VALUES = new Set([
  0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
  0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
]);

function formatIpv4(buf: Buffer, offset: number): string {
  return `${buf[offset]}.${buf[offset + 1]}.${buf[offset + 2]}.${buf[offset + 3]}`;
}

function formatIpv6(buf: Buffer, offset: number): string {
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) {
    groups.push(buf.readUInt16BE(offset + i).toString(16));
  }
  return groups.join(':');
}

function parseDnsQueryName(udpPayload: Buffer): string | null {
  // Minimum DNS header is 12 bytes
  if (udpPayload.length < 17) return null;
  const qdCount = udpPayload.readUInt16BE(4);
  if (qdCount < 1 || qdCount > 16) return null;
  let pos = 12;
  const labels: string[] = [];
  let steps = 0;
  while (pos < udpPayload.length && steps < 32) {
    const len = udpPayload[pos++];
    if (len === 0) break;
    if (len > 63 || pos + len > udpPayload.length) return null;
    const lbl = udpPayload.subarray(pos, pos + len).toString('ascii');
    if (!/^[a-zA-Z0-9_-]+$/.test(lbl)) return null;
    labels.push(lbl);
    pos += len;
    steps++;
  }
  if (labels.length < 2) return null;
  return labels.join('.').toLowerCase();
}

function parseTlsClientHelloHeaders(tcpPayload: Buffer): {
  sni: string | null;
  alpn: string | null;
  ja3: string | null;
  tlsVersion: string | null;
  cipherSuite: string | null;
} | null {
  // TLS Record Header (5 bytes): ContentType=22 (Handshake), Version (0x0301..0x0304)
  if (tcpPayload.length < 44) return null;
  if (tcpPayload[0] !== 0x16 || tcpPayload[1] !== 0x03) return null;
  // HandshakeType=1 (ClientHello)
  if (tcpPayload[5] !== 0x01) return null;

  const clientVersion = tcpPayload.readUInt16BE(9);
  let pos = 11 + 32; // Skip ClientVersion(2) + Random(32)
  if (pos >= tcpPayload.length) return null;

  const sessionIdLen = tcpPayload[pos++];
  pos += sessionIdLen;
  if (pos + 2 > tcpPayload.length) return null;

  const cipherLen = tcpPayload.readUInt16BE(pos);
  pos += 2;
  if (pos + cipherLen > tcpPayload.length || cipherLen % 2 !== 0) return null;

  const ciphers: number[] = [];
  for (let i = 0; i < cipherLen; i += 2) {
    const c = tcpPayload.readUInt16BE(pos + i);
    if (!TLS_GREASE_VALUES.has(c)) ciphers.push(c);
  }
  pos += cipherLen;
  if (pos + 1 > tcpPayload.length) return null;

  const compLen = tcpPayload[pos++];
  pos += compLen;
  if (pos + 2 > tcpPayload.length) {
    return {
      sni: null,
      alpn: null,
      ja3: null,
      tlsVersion: `0x${clientVersion.toString(16)}`,
      cipherSuite: ciphers[0] !== undefined ? `0x${ciphers[0].toString(16).padStart(4, '0')}` : null,
    };
  }

  const extTotalLen = tcpPayload.readUInt16BE(pos);
  pos += 2;
  const extEnd = Math.min(tcpPayload.length, pos + extTotalLen);

  let sni: string | null = null;
  let alpn: string | null = null;
  const extensions: number[] = [];
  const ellipticCurves: number[] = [];
  const ecPointFormats: number[] = [];

  while (pos + 4 <= extEnd) {
    const extType = tcpPayload.readUInt16BE(pos);
    const extLen = tcpPayload.readUInt16BE(pos + 2);
    pos += 4;
    if (pos + extLen > extEnd) break;

    if (!TLS_GREASE_VALUES.has(extType)) {
      extensions.push(extType);
    }

    if (extType === 0x0000 && extLen >= 5) {
      // SNI extension
      const nameType = tcpPayload[pos + 2];
      const nameLen = tcpPayload.readUInt16BE(pos + 3);
      if (nameType === 0 && pos + 5 + nameLen <= pos + extLen) {
        const rawHost = tcpPayload.subarray(pos + 5, pos + 5 + nameLen).toString('ascii').trim();
        if (/^[a-zA-Z0-9._-]+$/.test(rawHost)) sni = rawHost.toLowerCase();
      }
    } else if (extType === 0x0010 && extLen >= 4) {
      // ALPN
      const firstProtoLen = tcpPayload[pos + 2];
      if (firstProtoLen > 0 && pos + 3 + firstProtoLen <= pos + extLen) {
        alpn = tcpPayload.subarray(pos + 3, pos + 3 + firstProtoLen).toString('ascii').replace(/[^a-zA-Z0-9./_-]/g, '');
      }
    } else if (extType === 0x000a && extLen >= 4) {
      // Supported groups
      const listLen = tcpPayload.readUInt16BE(pos);
      for (let i = 2; i + 1 < Math.min(extLen, 2 + listLen); i += 2) {
        const grp = tcpPayload.readUInt16BE(pos + i);
        if (!TLS_GREASE_VALUES.has(grp)) ellipticCurves.push(grp);
      }
    } else if (extType === 0x000b && extLen >= 2) {
      const fmtLen = tcpPayload[pos];
      for (let i = 1; i < Math.min(extLen, 1 + fmtLen); i++) {
        ecPointFormats.push(tcpPayload[pos + i]);
      }
    }

    pos += extLen;
  }

  const ja3Raw = [
    clientVersion,
    ciphers.join('-'),
    extensions.join('-'),
    ellipticCurves.join('-'),
    ecPointFormats.join('-'),
  ].join(',');
  const ja3 = crypto.createHash('md5').update(ja3Raw).digest('hex');

  return {
    sni,
    alpn,
    ja3,
    tlsVersion: clientVersion === 0x0303 ? 'TLSv1.2' : clientVersion === 0x0304 ? 'TLSv1.3' : `0x${clientVersion.toString(16)}`,
    cipherSuite: ciphers[0] !== undefined ? `0x${ciphers[0].toString(16).padStart(4, '0')}` : null,
  };
}

function parseLinkLayerPacket(
  pktBuf: Buffer,
  linkType: number,
  observedAt: string,
  origLen: number,
  uidPrefix: string,
  idx: number
): RawPacketMetadata | null {
  let offset = 0;
  let etherType = 0;

  if (linkType === 1) {
    // Ethernet II
    if (pktBuf.length < 14) return null;
    etherType = pktBuf.readUInt16BE(12);
    offset = 14;
    if (etherType === 0x8100 && pktBuf.length >= 18) {
      // 802.1Q VLAN
      etherType = pktBuf.readUInt16BE(16);
      offset = 18;
    }
  } else if (linkType === 101) {
    // Raw IP
    const ver = (pktBuf[0] >> 4) & 0xf;
    etherType = ver === 6 ? 0x86dd : 0x0800;
  } else if (linkType === 113 && pktBuf.length >= 16) {
    // Linux cooked capture (SLL)
    etherType = pktBuf.readUInt16BE(14);
    offset = 16;
  } else {
    return null;
  }

  let srcIp = '';
  let dstIp = '';
  let ipProto = 0;
  let l4Offset = 0;

  if (etherType === 0x0800) {
    if (pktBuf.length < offset + 20) return null;
    const ihl = (pktBuf[offset] & 0x0f) * 4;
    if (ihl < 20 || pktBuf.length < offset + ihl) return null;
    ipProto = pktBuf[offset + 9];
    srcIp = formatIpv4(pktBuf, offset + 12);
    dstIp = formatIpv4(pktBuf, offset + 16);
    l4Offset = offset + ihl;
  } else if (etherType === 0x86dd) {
    if (pktBuf.length < offset + 40) return null;
    ipProto = pktBuf[offset + 6];
    srcIp = formatIpv6(pktBuf, offset + 8);
    dstIp = formatIpv6(pktBuf, offset + 24);
    l4Offset = offset + 40;
  } else {
    return null;
  }

  let transport = 'OTHER';
  let srcPort: number | null = null;
  let dstPort: number | null = null;
  let dissectorProtocol: string | null = null;
  let dnsQuery: string | null = null;
  let tlsSni: string | null = null;
  let tlsAlpn: string | null = null;
  let tlsJa3: string | null = null;
  let tlsCipherSuite: string | null = null;
  let tlsVersion: string | null = null;
  let stunType: string | null = null;
  let rtpSeq: number | null = null;
  let rtpSsrc: string | null = null;
  let rtpPayloadType: number | null = null;
  let rtpDetected = false;

  if (ipProto === 6 && pktBuf.length >= l4Offset + 20) {
    transport = 'TCP';
    srcPort = pktBuf.readUInt16BE(l4Offset);
    dstPort = pktBuf.readUInt16BE(l4Offset + 2);
    const tcpHeaderLen = ((pktBuf[l4Offset + 12] >> 4) & 0x0f) * 4;
    if (tcpHeaderLen >= 20 && pktBuf.length > l4Offset + tcpHeaderLen) {
      const l7 = pktBuf.subarray(l4Offset + tcpHeaderLen);
      const tls = parseTlsClientHelloHeaders(l7);
      if (tls) {
        dissectorProtocol = 'TLS';
        tlsSni = tls.sni;
        tlsAlpn = tls.alpn;
        tlsJa3 = tls.ja3;
        tlsCipherSuite = tls.cipherSuite;
        tlsVersion = tls.tlsVersion;
      }
    }
  } else if (ipProto === 17 && pktBuf.length >= l4Offset + 8) {
    transport = 'UDP';
    srcPort = pktBuf.readUInt16BE(l4Offset);
    dstPort = pktBuf.readUInt16BE(l4Offset + 2);
    const udpPayload = pktBuf.subarray(l4Offset + 8);

    // Check RFC 5389 STUN Magic Cookie (0x2112A442 at bytes 4..7)
    if (udpPayload.length >= 20 && udpPayload.readUInt32BE(4) === 0x2112a442) {
      const msgType = udpPayload.readUInt16BE(0);
      stunType = `0x${msgType.toString(16).padStart(4, '0')}`;
      dissectorProtocol = 'STUN';
    } else if (srcPort === 53 || dstPort === 53 || srcPort === 5353 || dstPort === 5353) {
      dnsQuery = parseDnsQueryName(udpPayload);
      dissectorProtocol = srcPort === 5353 || dstPort === 5353 ? 'MDNS' : 'DNS';
    } else if (udpPayload.length >= 12 && ((udpPayload[0] >> 6) & 0x3) === 2) {
      // Lightweight RTP v2 header check on non-DNS high UDP ports
      if (srcPort >= 1024 && dstPort >= 1024) {
        const pt = udpPayload[1] & 0x7f;
        if (pt <= 34 || (pt >= 96 && pt <= 127)) {
          rtpDetected = true;
          rtpPayloadType = pt;
          rtpSeq = udpPayload.readUInt16BE(2);
          rtpSsrc = `0x${udpPayload.readUInt32BE(8).toString(16).padStart(8, '0')}`;
          dissectorProtocol = 'RTP';
        }
      }
    }
  } else if (ipProto === 1) {
    transport = 'ICMP';
    dissectorProtocol = 'ICMP';
  } else if (ipProto === 58) {
    transport = 'ICMP';
    dissectorProtocol = 'ICMPv6';
  }

  return {
    eventUid: `${uidPrefix}-${idx}`,
    observedAt,
    srcIp,
    dstIp,
    srcPort,
    dstPort,
    transport,
    dissectorProtocol,
    packetLength: Math.max(pktBuf.length, origLen),
    dnsQuery,
    tlsSni,
    tlsAlpn,
    tlsJa3,
    tlsCipherSuite,
    tlsVersion,
    stunType,
    rtpDetected,
    rtpSeq,
    rtpSsrc,
    rtpPayloadType,
  };
}

export function parsePcapBuffer(buf: Buffer, maxEvents = 500): ParsedCaptureImport {
  if (buf.length < 24) {
    throw new Error('File too small to be a valid PCAP capture');
  }
  const magicLE = buf.readUInt32LE(0);
  const magicBE = buf.readUInt32BE(0);
  let littleEndian = true;
  let nanoSec = false;

  if (magicLE === 0xa1b2c3d4) {
    littleEndian = true;
  } else if (magicBE === 0xa1b2c3d4) {
    littleEndian = false;
  } else if (magicLE === 0xa1b23c4d) {
    littleEndian = true;
    nanoSec = true;
  } else if (magicBE === 0xa1b23c4d) {
    littleEndian = false;
    nanoSec = true;
  } else {
    throw new Error('Unsupported PCAP magic header');
  }

  const read32 = (off: number) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const linkType = read32(20) & 0x0fffffff;
  let pos = 24;
  const events: RawPacketMetadata[] = [];
  let skippedRecords = 0;
  let idx = 0;

  while (pos + 16 <= buf.length && events.length < maxEvents) {
    const tsSec = read32(pos);
    const tsSub = read32(pos + 4);
    const inclLen = read32(pos + 8);
    const origLen = read32(pos + 12);
    pos += 16;

    if (inclLen > 65535 || pos + inclLen > buf.length) break;
    const pktSlice = buf.subarray(pos, pos + inclLen);
    pos += inclLen;

    const ms = tsSec * 1000 + (nanoSec ? Math.floor(tsSub / 1e6) : Math.floor(tsSub / 1000));
    const observedAt = new Date(ms > 0 ? ms : Date.now()).toISOString();

    const parsed = parseLinkLayerPacket(pktSlice, linkType, observedAt, origLen, 'pcap', idx++);
    if (parsed) events.push(parsed);
    else skippedRecords++;
  }

  return { format: 'pcap', events, skippedRecords };
}

export function parsePcapngBuffer(buf: Buffer, maxEvents = 500): ParsedCaptureImport {
  if (buf.length < 28 || buf.readUInt32LE(0) !== 0x0a0d0d0a) {
    throw new Error('Invalid PCAPNG Section Header Block');
  }
  const bom = buf.readUInt32LE(8);
  const littleEndian = bom === 0x1a2b3c4d;
  const read32 = (off: number) => (littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off));
  const read16 = (off: number) => (littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off));

  let pos = 0;
  let currentLinkType = 1;
  const events: RawPacketMetadata[] = [];
  let skippedRecords = 0;
  let idx = 0;

  while (pos + 12 <= buf.length && events.length < maxEvents) {
    const blockType = read32(pos);
    const blockLen = read32(pos + 4);
    if (blockLen < 12 || pos + blockLen > buf.length) break;

    if (blockType === 0x00000001 && blockLen >= 20) {
      // Interface Description Block
      currentLinkType = read16(pos + 8);
    } else if (blockType === 0x00000006 && blockLen >= 32) {
      // Enhanced Packet Block
      const tsHigh = read32(pos + 12);
      const tsLow = read32(pos + 16);
      const capturedLen = read32(pos + 20);
      const origLen = read32(pos + 24);
      const dataStart = pos + 28;
      if (dataStart + capturedLen <= pos + blockLen) {
        const micro = tsHigh * 4294967296 + tsLow;
        const observedAt = new Date(micro > 0 ? Math.floor(micro / 1000) : Date.now()).toISOString();
        const parsed = parseLinkLayerPacket(
          buf.subarray(dataStart, dataStart + capturedLen),
          currentLinkType,
          observedAt,
          origLen,
          'pcapng',
          idx++
        );
        if (parsed) events.push(parsed);
        else skippedRecords++;
      }
    }

    pos += blockLen;
  }

  return { format: 'pcapng', events, skippedRecords };
}

export function parseSuricataEveText(text: string, maxEvents = 500): ParsedCaptureImport {
  const lines = text.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const events: RawPacketMetadata[] = [];
  let skippedRecords = 0;

  for (let i = 0; i < lines.length && events.length < maxEvents; i++) {
    try {
      const obj = JSON.parse(lines[i]);
      if (!obj || typeof obj !== 'object' || !obj.src_ip || !obj.dest_ip) {
        skippedRecords++;
        continue;
      }
      const protoRaw = String(obj.proto || obj.app_proto || 'TCP').toUpperCase();
      const eventType = String(obj.event_type || '').toLowerCase();
      const dnsQuery = obj.dns?.rrname || (Array.isArray(obj.dns?.queries) ? obj.dns.queries[0]?.rrname : null) || null;
      const tlsSni = obj.tls?.sni || null;
      const tlsJa3 = obj.tls?.ja3?.hash || (typeof obj.tls?.ja3 === 'string' ? obj.tls.ja3 : null) || null;
      const tlsAlpn = Array.isArray(obj.tls?.alpn) ? obj.tls.alpn[0] : obj.tls?.alpn || null;
      const tlsVersion = obj.tls?.version || null;
      const tlsCipherSuite = obj.tls?.cipher || null;
      const httpHost = obj.http?.hostname || null;

      let dissectorProtocol: string | null = null;
      if (eventType === 'dns' || dnsQuery) dissectorProtocol = 'DNS';
      else if (eventType === 'tls' || tlsSni || tlsJa3) dissectorProtocol = 'TLS';
      else if (eventType === 'http' || httpHost) dissectorProtocol = 'HTTP';
      else if (eventType === 'sip' || obj.app_proto === 'sip') dissectorProtocol = 'SIP';
      else if (obj.app_proto && obj.app_proto !== 'failed') dissectorProtocol = String(obj.app_proto).toUpperCase();

      const observedAt = obj.timestamp ? new Date(obj.timestamp).toISOString() : new Date().toISOString();
      const packetLength = Number(obj.flow?.bytes_toserver || 0) + Number(obj.flow?.bytes_toclient || 0) || Number(obj.length || 128);

      events.push({
        eventUid: `eve-${obj.flow_id || i}-${i}`,
        observedAt,
        srcIp: String(obj.src_ip),
        dstIp: String(obj.dest_ip),
        srcPort: obj.src_port != null ? Number(obj.src_port) : null,
        dstPort: obj.dest_port != null ? Number(obj.dest_port) : null,
        transport: protoRaw,
        dissectorProtocol,
        packetLength: Math.min(65535, Math.max(0, packetLength)),
        dnsQuery,
        tlsSni,
        tlsAlpn,
        tlsJa3,
        tlsCipherSuite,
        tlsVersion,
        httpHost,
        sipMethod: obj.sip?.method || null,
        sipStatusCode: obj.sip?.code ? String(obj.sip.code) : null,
      });
    } catch {
      skippedRecords++;
    }
  }

  return { format: 'suricata_eve', events, skippedRecords };
}

export function parseZeekLogText(text: string, maxEvents = 500): ParsedCaptureImport {
  const lines = text.split(/\r?\n/);
  const events: RawPacketMetadata[] = [];
  let skippedRecords = 0;
  let separator = '\t';
  let fields: string[] | null = null;

  for (let i = 0; i < lines.length && events.length < maxEvents; i++) {
    const line = lines[i].trim();
    if (!line) continue;

    if (line.startsWith('#separator')) {
      const hex = line.split(/\s+/)[1];
      if (hex === '\\x09') separator = '\t';
      continue;
    }
    if (line.startsWith('#fields')) {
      fields = line.split(separator).slice(1);
      continue;
    }
    if (line.startsWith('#')) continue;

    let obj: Record<string, any> | null = null;
    if (line.startsWith('{')) {
      try {
        obj = JSON.parse(line);
      } catch {
        skippedRecords++;
        continue;
      }
    } else if (fields) {
      const cols = line.split(separator);
      obj = {};
      for (let c = 0; c < fields.length; c++) {
        obj[fields[c]] = cols[c] === '-' ? null : cols[c];
      }
    } else {
      skippedRecords++;
      continue;
    }
    if (!obj || typeof obj !== 'object') {
      skippedRecords++;
      continue;
    }

    const srcIp = obj['id.orig_h'] || obj.orig_h || obj.src_ip;
    const dstIp = obj['id.resp_h'] || obj.resp_h || obj.dst_ip;
    if (!srcIp || !dstIp) {
      skippedRecords++;
      continue;
    }

    const tsNum = Number(obj.ts);
    const observedAt = Number.isFinite(tsNum) && tsNum > 1e8 ? new Date(tsNum * 1000).toISOString() : new Date().toISOString();
    const transport = String(obj.proto || 'TCP').toUpperCase();
    const dnsQuery = obj.query || null;
    const tlsSni = obj.server_name || null;
    const tlsJa3 = obj.ja3 || null;
    const tlsCipherSuite = obj.cipher || null;
    const tlsVersion = obj.version || null;
    const tlsAlpn = obj.next_protocol || null;
    const httpHost = obj.host || null;

    let dissectorProtocol: string | null = null;
    if (dnsQuery) dissectorProtocol = 'DNS';
    else if (tlsSni || tlsJa3 || tlsCipherSuite) dissectorProtocol = 'TLS';
    else if (httpHost) dissectorProtocol = 'HTTP';
    else if (obj.service) dissectorProtocol = String(obj.service).toUpperCase();

    const bytes = Number(obj.orig_ip_bytes || obj.orig_bytes || 0) + Number(obj.resp_ip_bytes || obj.resp_bytes || 0) || 128;

    events.push({
      eventUid: `zeek-${obj.uid || i}-${i}`,
      observedAt,
      srcIp: String(srcIp),
      dstIp: String(dstIp),
      srcPort: obj['id.orig_p'] != null ? Number(obj['id.orig_p']) : null,
      dstPort: obj['id.resp_p'] != null ? Number(obj['id.resp_p']) : null,
      transport,
      dissectorProtocol,
      packetLength: Math.min(65535, Math.max(0, bytes)),
      dnsQuery,
      tlsSni,
      tlsAlpn,
      tlsJa3,
      tlsCipherSuite,
      tlsVersion,
      httpHost,
      sipMethod: obj.method || null,
      sipStatusCode: obj.status_code ? String(obj.status_code) : null,
    });
  }

  return { format: 'zeek_log', events, skippedRecords };
}

export function detectAndParseCaptureFile(
  rawBuffer: Buffer,
  fileName = '',
  requestedFormat: 'auto' | 'pcap' | 'pcapng' | 'suricata' | 'zeek' | 'queue' = 'auto',
  maxEvents = 500
): ParsedCaptureImport {
  if (rawBuffer.length >= 4) {
    const magicLE = rawBuffer.readUInt32LE(0);
    const magicBE = rawBuffer.readUInt32BE(0);
    if (requestedFormat === 'pcapng' || magicLE === 0x0a0d0d0a) {
      return parsePcapngBuffer(rawBuffer, maxEvents);
    }
    if (
      requestedFormat === 'pcap' ||
      magicLE === 0xa1b2c3d4 ||
      magicBE === 0xa1b2c3d4 ||
      magicLE === 0xa1b23c4d ||
      magicBE === 0xa1b23c4d
    ) {
      return parsePcapBuffer(rawBuffer, maxEvents);
    }
  }

  const text = rawBuffer.toString('utf8').trim();
  if (!text) throw new Error('Uploaded file is empty');

  if (requestedFormat === 'queue' || (text.startsWith('{') && text.includes('"events"'))) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed.events)) {
        return {
          format: 'packetscope_queue',
          events: parsed.events.slice(0, maxEvents),
          skippedRecords: Math.max(0, parsed.events.length - maxEvents),
        };
      }
    } catch {
      // fall through
    }
  }

  if (
    requestedFormat === 'zeek' ||
    text.includes('#fields') ||
    text.includes('"id.orig_h"') ||
    fileName.toLowerCase().endsWith('.log')
  ) {
    return parseZeekLogText(text, maxEvents);
  }

  if (
    requestedFormat === 'suricata' ||
    text.includes('"event_type"') ||
    text.includes('"src_ip"')
  ) {
    return parseSuricataEveText(text, maxEvents);
  }

  throw new Error('Could not recognize capture format. Supported: .pcap, .pcapng, Suricata eve.json, Zeek .log, or PacketScope queue JSON.');
}
