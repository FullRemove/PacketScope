import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  stripCidrSuffix,
  isPrivateOrReservedIp,
  normalizeIp,
  inferTrafficDirection,
} from './ipUtils';
import { analyzeProtocol, decodeStunMessageType } from './protocolEngine';
import { classifyApplication } from './applicationEngine';
import { calculateVoipMos } from './voipMos';
import { analyzeRtpJitter } from './rtpJitter';
import { buildVoipLatencyHeatmap } from './voipLatencyHeatmap';
import { evaluateMosThresholdAlerts } from './voipMosAlerts';
import { buildVoipMosTrend } from './voipMosTrend';
import { packVoipSignalingCircles } from './voipSignalingPack';
import { describeRtpPayloadType, sanitizeRtpSsrc } from './rtpCodecs';
import { buildTrafficFingerprints } from './trafficFingerprint';
import { buildCallDetailRecords } from './callDetailRecords';
import { evaluateVoipPolicyAlerts } from './voipSecurityAlerts';
import { buildVoipGeoMosHeatmap } from './voipGeoMosHeatmap';
import {
  buildProtocolAnalysisJsonReport,
  buildProtocolDropdownOptions,
  isVoipSectionVisibleForProtocol,
  matchesProtocolRecent,
  matchesProtocolSummary,
  projectProtocolSummaryRow,
} from './protocolFilter';
import type { ProtocolSummaryItem } from '../types/packetscope';
import { closeDbSafely, resetDbForTests } from '../server/db/sqlite';
import {
  buildLast60MinutesVolumeSeries,
  mergeRealtimePacketsInto60mSeries,
} from './trafficTimeline';
import { formatTrafficFeedCsv } from './csvExport';
import { parseGeoProviderPayload } from './ipIntel';
import { classifyTlsFingerprint, aggregateTlsFingerprints } from './tlsFingerprint';
import {
  detectPortScanSweeps,
  detectPeriodicBeaconing,
  detectHighEntropyDns,
  detectUnusualAsnShifts,
  analyzeMetadataAnomalies,
} from './anomalyDetector';
import {
  parsePcapBuffer,
  parseSuricataEveText,
  parseZeekLogText,
  detectAndParseCaptureFile,
} from './headerImport';
import { buildTopologyGraph } from './topologyGraph';
import { validateBpfFilter, evaluateSensorHealth } from './bpfPresets';
import { computeRetentionCutoffs } from './retention';

test('IP utilities strip CIDR /32 suffixes and exclude private/reserved IPs', () => {
  assert.equal(stripCidrSuffix('10.33.24.244/32'), '10.33.24.244');
  assert.equal(stripCidrSuffix('2001:4860:4860::8888/128'), '2001:4860:4860::8888');
  assert.equal(normalizeIp('192.168.1.15/24'), '192.168.1.15');
  assert.equal(normalizeIp('not-an-ip'), null);

  assert.equal(isPrivateOrReservedIp('10.33.24.244/32'), true);
  assert.equal(isPrivateOrReservedIp('172.16.0.5'), true);
  assert.equal(isPrivateOrReservedIp('192.168.1.1'), true);
  assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
  assert.equal(isPrivateOrReservedIp('100.64.0.1'), true);
  assert.equal(isPrivateOrReservedIp('169.254.10.1'), true);
  assert.equal(isPrivateOrReservedIp('224.0.0.251'), true);
  assert.equal(isPrivateOrReservedIp('8.8.8.8'), false);
  assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);

  assert.equal(inferTrafficDirection('10.0.0.5', '8.8.8.8'), 'outbound');
  assert.equal(inferTrafficDirection('8.8.8.8', '10.0.0.5'), 'inbound');
  assert.equal(inferTrafficDirection('192.168.1.2', '10.0.0.5'), 'internal');
});

test('STUN/TURN decoder accurately distinguishes Binding vs TURN Allocate and rejects arbitrary UDP', () => {
  const bindReq = decodeStunMessageType('0x0001');
  assert.ok(bindReq);
  assert.equal(bindReq.method, 'Binding');
  assert.equal(bindReq.msgClass, 'Request');
  assert.equal(bindReq.isTurn, false);

  const bindResp = decodeStunMessageType('0x0101');
  assert.ok(bindResp);
  assert.equal(bindResp.method, 'Binding');
  assert.equal(bindResp.msgClass, 'Success Response');
  assert.equal(bindResp.isTurn, false);

  const turnAlloc = decodeStunMessageType('0x0003');
  assert.ok(turnAlloc);
  assert.equal(turnAlloc.method, 'Allocate');
  assert.equal(turnAlloc.msgClass, 'Request');
  assert.equal(turnAlloc.isTurn, true);

  // Arbitrary UDP on port 3478 WITHOUT STUN dissection must NOT be labeled confirmed STUN
  const arbitraryUdp = analyzeProtocol({
    observedAt: '2026-11-14T12:00:00Z',
    srcIp: '10.0.0.12',
    dstIp: '198.51.100.44',
    srcPort: 54210,
    dstPort: 3478,
    transport: 'UDP',
    dissectorProtocol: 'UDP',
    packetLength: 140,
  });
  assert.equal(arbitraryUdp.protocol, 'UDP');
  assert.notEqual(arbitraryUdp.stunTurn?.category, 'confirmed_stun');
  assert.equal(arbitraryUdp.stunTurn?.positivelyDecoded, false);
});

test('Protocol engine confirms STUN and TURN on dynamic high UDP ports when dissector decodes it', () => {
  const stunDynamicPort = analyzeProtocol({
    observedAt: '2026-11-14T12:00:01Z',
    srcIp: '10.0.0.12',
    dstIp: '74.125.250.129',
    srcPort: 59123,
    dstPort: 52410,
    transport: 'UDP',
    dissectorProtocol: 'STUN',
    packetLength: 96,
    stunType: '0x0001',
    stunAttributes: 'USERNAME, ICE-CONTROLLING, PRIORITY, MESSAGE-INTEGRITY, FINGERPRINT',
  });
  assert.equal(stunDynamicPort.protocol, 'STUN');
  assert.equal(stunDynamicPort.dissectorConfirmed, true);
  assert.equal(stunDynamicPort.stunTurn?.category, 'confirmed_stun');
  assert.equal(stunDynamicPort.stunTurn?.positivelyDecoded, true);

  const turnAlloc = analyzeProtocol({
    observedAt: '2026-11-14T12:00:02Z',
    srcIp: '10.0.0.12',
    dstIp: '52.114.77.22',
    srcPort: 59124,
    dstPort: 3478,
    transport: 'UDP',
    dissectorProtocol: 'STUN',
    packetLength: 128,
    stunType: '0x0003',
  });
  assert.equal(turnAlloc.protocol, 'TURN');
  assert.equal(turnAlloc.stunTurn?.category, 'confirmed_turn');

  const dtlsMedia = analyzeProtocol({
    observedAt: '2026-11-14T12:00:03Z',
    srcIp: '10.0.0.12',
    dstIp: '52.114.77.22',
    srcPort: 59125,
    dstPort: 50004,
    transport: 'UDP',
    dissectorProtocol: 'DTLSv1.2',
    packetLength: 210,
  });
  assert.equal(dtlsMedia.stunTurn?.category, 'suspected_webrtc');
  assert.equal(dtlsMedia.stunTurn?.positivelyDecoded, false);
});

test('Application engine enforces confidence levels and never infers Messenger from Facebook IP alone', () => {
  const pktTls = {
    observedAt: '2026-11-14T12:00:03Z',
    srcIp: '10.0.0.12',
    dstIp: '157.240.22.53',
    srcPort: 55100,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 517,
    tlsSni: 'web.whatsapp.com',
  };
  const protoTls = analyzeProtocol(pktTls);
  const appWa = classifyApplication(pktTls, protoTls);
  assert.equal(appWa.appName, 'WhatsApp');
  assert.equal(appWa.confidence, 'HIGH');

  // Facebook ASN/Org hint WITHOUT Messenger SNI/DNS must remain UNCLASSIFIED
  const pktFbIpOnly = {
    observedAt: '2026-11-14T12:00:04Z',
    srcIp: '10.0.0.12',
    dstIp: '157.240.22.35',
    srcPort: 55101,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 200,
  };
  const protoFb = analyzeProtocol(pktFbIpOnly);
  const appFb = classifyApplication(pktFbIpOnly, protoFb, 'Meta Platforms, Inc.');
  assert.equal(appFb.appName, 'Unclassified');
  assert.equal(appFb.confidence, 'UNCLASSIFIED');

  const pktSnap = {
    observedAt: '2026-11-14T12:00:05Z',
    srcIp: '10.0.0.12',
    dstIp: '34.120.0.1',
    srcPort: 55102,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 412,
    tlsSni: 'app.snapchat.com',
  };
  assert.equal(classifyApplication(pktSnap, analyzeProtocol(pktSnap)).appName, 'Snapchat');

  const pktSignal = {
    observedAt: '2026-11-14T12:00:06Z',
    srcIp: '10.0.0.12',
    dstIp: '76.223.92.165',
    srcPort: 55103,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 390,
    tlsSni: 'chat.signal.org',
  };
  const appSignal = classifyApplication(pktSignal, analyzeProtocol(pktSignal));
  assert.equal(appSignal.appName, 'Signal');
  assert.equal(appSignal.category, 'messaging_chat');

  const pktWebex = {
    observedAt: '2026-11-14T12:00:07Z',
    srcIp: '10.0.0.12',
    dstIp: '170.72.10.20',
    srcPort: 55104,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 480,
    tlsSni: 'meetings.webex.com',
  };
  const appWebex = classifyApplication(pktWebex, analyzeProtocol(pktWebex));
  assert.equal(appWebex.appName, 'Cisco Webex');
  assert.equal(appWebex.category, 'voip_video');
  assert.equal(appWebex.confidence, 'HIGH');

  const pktSlack = {
    observedAt: '2026-11-14T12:00:08Z',
    srcIp: '10.0.0.12',
    dstIp: '54.192.10.11',
    srcPort: 55105,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 310,
    tlsSni: 'wss-primary.slack.com',
  };
  const appSlack = classifyApplication(pktSlack, analyzeProtocol(pktSlack));
  assert.equal(appSlack.appName, 'Slack');
  assert.equal(appSlack.category, 'messaging_chat');

  const pktJitsi = {
    observedAt: '2026-11-14T12:00:09Z',
    srcIp: '10.0.0.12',
    dstIp: '104.18.10.10',
    srcPort: 55106,
    dstPort: 443,
    transport: 'UDP',
    dissectorProtocol: 'QUIC',
    packetLength: 520,
    tlsSni: 'meet.jit.si',
  };
  const appJitsi = classifyApplication(pktJitsi, analyzeProtocol(pktJitsi));
  assert.equal(appJitsi.appName, 'Jitsi Meet');
  assert.equal(appJitsi.category, 'voip_video');

  const pktFaceTime = {
    observedAt: '2026-11-14T12:00:10Z',
    srcIp: '10.0.0.12',
    dstIp: '17.248.10.10',
    srcPort: 55107,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'TLSv1.3',
    packetLength: 290,
    tlsSni: 'init.ess.apple.com',
  };
  const appFaceTime = classifyApplication(pktFaceTime, analyzeProtocol(pktFaceTime));
  assert.equal(appFaceTime.appName, 'Apple FaceTime');
  assert.equal(appFaceTime.category, 'voip_video');
});

test('Protocol and application engines detect SIP VoIP signaling, RTP media, and chat signaling accurately', () => {
  const sipInvite = {
    observedAt: '2026-11-14T12:01:00Z',
    srcIp: '10.0.0.12',
    dstIp: '198.51.100.20',
    srcPort: 5060,
    dstPort: 5060,
    transport: 'UDP',
    dissectorProtocol: 'SIP',
    packetLength: 640,
    sipMethod: 'INVITE',
  };
  const sipProto = analyzeProtocol(sipInvite);
  assert.equal(sipProto.protocol, 'SIP');
  assert.equal(sipProto.protocolRole, 'voip_signaling');
  assert.equal(sipProto.dissectorConfirmed, true);
  assert.ok(sipProto.evidence.includes('INVITE'));

  const sipApp = classifyApplication(sipInvite, sipProto);
  assert.equal(sipApp.appName, 'SIP / VoIP Infrastructure');
  assert.equal(sipApp.category, 'voip_video');
  assert.equal(sipApp.communicationRole, 'voip_signaling');
  assert.equal(sipApp.confidence, 'HIGH');

  const rtpPkt = {
    observedAt: '2026-11-14T12:01:01Z',
    srcIp: '10.0.0.12',
    dstIp: '198.51.100.20',
    srcPort: 16384,
    dstPort: 16386,
    transport: 'UDP',
    dissectorProtocol: 'RTP',
    packetLength: 214,
    rtpDetected: true,
  };
  const rtpProto = analyzeProtocol(rtpPkt);
  assert.equal(rtpProto.protocol, 'RTP');
  assert.equal(rtpProto.protocolRole, 'media_transport');
  assert.equal(rtpProto.stunTurn?.category, 'suspected_webrtc');

  const mtprotoPkt = {
    observedAt: '2026-11-14T12:01:02Z',
    srcIp: '10.0.0.12',
    dstIp: '149.154.167.50',
    srcPort: 55200,
    dstPort: 443,
    transport: 'TCP',
    dissectorProtocol: 'MTPROTO',
    packetLength: 180,
  };
  const mtProto = analyzeProtocol(mtprotoPkt);
  assert.equal(mtProto.protocol, 'MTPROTO');
  assert.equal(mtProto.protocolRole, 'chat_signaling');
  const mtApp = classifyApplication(mtprotoPkt, mtProto);
  assert.equal(mtApp.appName, 'Telegram');
  assert.equal(mtApp.category, 'messaging_chat');
  assert.equal(mtApp.communicationRole, 'chat_signaling');
});

test('SQLite initializer self-heals when orphaned WAL/SHM exists without main db file', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ps-sqlite-heal-'));
  const dbPath = path.join(tmpDir, 'packetscope.db');
  fs.writeFileSync(`${dbPath}-wal`, Buffer.from('corrupt-orphaned-wal-data'));
  fs.writeFileSync(`${dbPath}-shm`, Buffer.from('corrupt-orphaned-shm-data'));

  try {
    const db = resetDbForTests(dbPath);
    const check = db.prepare('PRAGMA quick_check').get() as { quick_check?: string };
    assert.equal(check?.quick_check, 'ok');
    assert.ok(fs.existsSync(path.join(tmpDir, 'recovery')));
    closeDbSafely();
  } finally {
    resetDbForTests(':memory:');
    closeDbSafely();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('VoIP MOS module calculates ITU-T G.107 E-model ratings across toll quality and degraded conditions', () => {
  const tollQuality = calculateVoipMos({ avgJitterMs: 0, packetLossPct: 0 });
  assert.ok(tollQuality.mosScore >= 4.3 && tollQuality.mosScore <= 4.45);
  assert.equal(tollQuality.rating, 'excellent');
  assert.ok(tollQuality.rFactor >= 90);

  const moderate = calculateVoipMos({ avgJitterMs: 35, packetLossPct: 2.5 });
  assert.ok(moderate.mosScore >= 3.8 && moderate.mosScore < tollQuality.mosScore);
  assert.ok(moderate.rating === 'good' || moderate.rating === 'fair');

  const severe = calculateVoipMos({ avgJitterMs: 90, packetLossPct: 14 });
  assert.ok(severe.mosScore < 3.1);
  assert.equal(severe.rating, 'bad');

  const clampedFloor = calculateVoipMos({ avgJitterMs: 500, packetLossPct: 95 });
  assert.equal(clampedFloor.mosScore, 1.0);
  assert.equal(clampedFloor.rating, 'bad');
});

test('RTP jitter analyzer computes RFC 3550 smoothed jitter, cadence-gap packet loss, talkspurt resets, and MOS', () => {
  const base = Date.parse('2026-11-28T10:00:00.000Z');
  const iso = (offsetMs: number) => new Date(base + offsetMs).toISOString();

  // Stream 1: steady 20ms pacing -> 0ms jitter, 0% loss, excellent MOS
  const stableOffsets = [0, 20, 40, 60, 80, 100];
  // Stream 2: noisy 20ms stream with jitter burst AND dropped packets (80ms gap = ~3 missing packets)
  const unstableOffsets = [0, 20, 40, 140, 160, 270, 290, 310];
  // Stream 3: 2 packets only -> safe zero jitter, no NaN
  const twoPktOffsets = [0, 20];
  // Stream 4: talkspurt gap > 5000ms should reset cleanly instead of inflating jitter
  const gapOffsets = [0, 20, 40, 8000, 8020, 8040];

  const report = analyzeRtpJitter([
    ...stableOffsets.map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.10/32',
      srcPort: 16384,
      dstIp: '198.51.100.20',
      dstPort: 16386,
      protocol: 'RTP',
      packetLength: 214,
    })),
    ...unstableOffsets.map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.11',
      srcPort: 18000,
      dstIp: '203.0.113.50',
      dstPort: 18002,
      protocol: 'SRTP',
      packetLength: 220,
    })),
    ...twoPktOffsets.map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.12',
      srcPort: 19000,
      dstIp: '203.0.113.51',
      dstPort: 19002,
      protocol: 'RTP',
      packetLength: 180,
    })),
    ...gapOffsets.map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.13',
      srcPort: 20000,
      dstIp: '203.0.113.52',
      dstPort: 20002,
      protocol: 'RTP',
      packetLength: 190,
    })),
  ]);

  assert.equal(report.totalStreams, 4);
  assert.equal(report.unstableStreams, 1);
  assert.ok(report.instabilityEvents >= 2);
  assert.ok(report.overallPeakJitterMs >= 90);

  const unstable = report.streams[0];
  assert.equal(unstable.srcIp, '10.33.24.11');
  assert.equal(unstable.status, 'unstable');
  assert.ok(unstable.maxJitterMs >= 90);
  assert.ok(unstable.avgJitterMs > 20);
  assert.ok(unstable.estimatedLostPackets >= 4);
  assert.ok(unstable.packetLossPct > 20);
  assert.ok(unstable.mosScore < 3.6);
  assert.ok(unstable.points.length >= 4);

  const stable = report.streams.find((s) => s.srcIp === '10.33.24.10')!;
  assert.equal(stable.status, 'stable');
  assert.equal(stable.avgJitterMs, 0);
  assert.equal(stable.maxJitterMs, 0);
  assert.equal(stable.packetLossPct, 0);
  assert.equal(stable.mosRating, 'excellent');
  assert.ok(stable.mosScore >= 4.3);

  const gapStream = report.streams.find((s) => s.srcIp === '10.33.24.13')!;
  assert.equal(gapStream.status, 'stable');
  assert.equal(gapStream.maxJitterMs, 0);

  const twoPkt = report.streams.find((s) => s.srcIp === '10.33.24.12')!;
  assert.equal(Number.isFinite(twoPkt.mosScore), true);
  assert.equal(twoPkt.points.length, 0);
});

test('VoIP latency heatmap correlates simultaneous arrival delay bottlenecks across distinct endpoints', () => {
  const base = Date.parse('2026-11-28T11:00:00.000Z');
  const iso = (offsetMs: number) => new Date(base + offsetMs).toISOString();

  // Two distinct VoIP endpoints both suffer a ~120ms spike around t=200ms
  const ep1 = [0, 20, 40, 60, 185, 205, 225, 245];
  const ep2 = [5, 25, 45, 65, 190, 210, 230, 250];
  // Third healthy endpoint stays steady at 20ms pacing
  const ep3 = [0, 20, 40, 60, 80, 100, 120, 140];

  const heatmap = buildVoipLatencyHeatmap(
    [
      ...ep1.map((off) => ({
        observedAt: iso(off),
        srcIp: '10.33.24.10/32',
        dstIp: '198.51.100.20',
        protocol: 'RTP',
      })),
      ...ep2.map((off) => ({
        observedAt: iso(off),
        srcIp: '10.33.24.11',
        dstIp: '203.0.113.50',
        protocol: 'SRTP',
      })),
      ...ep3.map((off) => ({
        observedAt: iso(off),
        srcIp: '10.33.24.12',
        dstIp: '74.125.250.129',
        protocol: 'STUN',
      })),
    ],
    { bucketCount: 8 }
  );

  assert.equal(heatmap.totalEndpoints, 3);
  assert.equal(heatmap.buckets.length, 8);
  assert.ok(heatmap.correlatedSpikes >= 1);
  assert.ok(heatmap.peakDelayMs >= 120);
  assert.ok(heatmap.bottleneckEndpoint !== null);
  assert.equal(heatmap.rows[0].srcIp.includes('/32'), false);
  assert.ok(
    heatmap.rows.some((r) => r.cells.some((c) => c.severity === 'bottleneck'))
  );
  assert.ok(
    heatmap.rows.some((r) => r.cells.some((c) => c.severity === 'nominal'))
  );

  const empty = buildVoipLatencyHeatmap([]);
  assert.equal(empty.totalEndpoints, 0);
  assert.equal(empty.rows.length, 0);
});

test('VoIP MOS threshold alert evaluator triggers on degraded streams and deduplicates open alerts', () => {
  const base = Date.parse('2026-11-28T12:00:00.000Z');
  const iso = (offsetMs: number) => new Date(base + offsetMs).toISOString();

  const report = analyzeRtpJitter([
    // Degraded SRTP stream (high jitter + loss -> low MOS < 3.5)
    ...[0, 20, 40, 140, 160, 270, 290, 310].map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.11',
      srcPort: 18000,
      dstIp: '203.0.113.50',
      dstPort: 18002,
      protocol: 'SRTP',
      packetLength: 220,
    })),
    // Healthy RTP stream (20ms pacing -> MOS ~4.40 >= 3.5)
    ...[0, 20, 40, 60, 80, 100].map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.10',
      srcPort: 16384,
      dstIp: '198.51.100.20',
      dstPort: 16386,
      protocol: 'RTP',
      packetLength: 214,
    })),
    // 2-packet stub -> must not trigger false alert
    ...[0, 20].map((off) => ({
      observedAt: iso(off),
      sensorName: 'Edge-Sensor-01',
      srcIp: '10.33.24.19',
      srcPort: 19000,
      dstIp: '203.0.113.99',
      dstPort: 19002,
      protocol: 'RTP',
      packetLength: 180,
    })),
  ]);

  const rules = [
    {
      id: 'rul_mos_1',
      name: 'VoIP Call Quality Guard',
      ruleType: 'voip_mos_below',
      threshold: 3.5,
      windowMinutes: 5,
      severity: 'critical' as const,
      enabled: true,
    },
    {
      id: 'rul_mos_disabled',
      name: 'Disabled Guard',
      ruleType: 'voip_mos_below',
      threshold: 4.5,
      windowMinutes: 5,
      severity: 'info' as const,
      enabled: false,
    },
  ];

  const triggered = evaluateMosThresholdAlerts(report.streams, rules, [], base);
  assert.equal(triggered.length, 1);
  assert.equal(triggered[0].ruleId, 'rul_mos_1');
  assert.equal(triggered[0].severity, 'critical');
  assert.ok(triggered[0].title.includes('3.50'));
  assert.ok(triggered[0].description.includes('10.33.24.11:18000 → 203.0.113.50:18002'));

  // Deduplication: if an open alert already exists for the same rule & stream, do not re-trigger
  const deduped = evaluateMosThresholdAlerts(
    report.streams,
    rules,
    [
      {
        ruleId: 'rul_mos_1',
        description: triggered[0].description,
        status: 'open',
        triggeredAt: iso(320),
      },
    ],
    base + 500
  );
  assert.equal(deduped.length, 0);
});

test('VoIP MOS trend analyzer distinguishes healthy calls, transient hiccups, and chronic degradation', () => {
  const base = Date.parse('2026-11-28T13:00:00.000Z');
  const iso = (offsetMs: number) => new Date(base + offsetMs).toISOString();

  // 1. Healthy steady call
  const healthySamples = Array.from({ length: 12 }, (_, idx) => ({
    observedAt: iso(idx * 20),
    intervalMs: 20,
    jitterMs: 1,
    lostPackets: 0,
  }));
  const healthy = buildVoipMosTrend(healthySamples);
  assert.equal(healthy.mosPattern, 'healthy');
  assert.equal(healthy.degradedWindows, 0);
  assert.ok(healthy.minMosScore >= 4.3);
  assert.ok(healthy.mosTimeline.length >= 6);

  // 2. Transient hiccup: healthy, brief burst/drop, then recovers cleanly
  const hiccupSamples = Array.from({ length: 14 }, (_, idx) => ({
    observedAt: iso(idx * 20),
    intervalMs: idx === 6 ? 100 : 20,
    jitterMs: idx === 6 || idx === 7 ? 75 : 1,
    lostPackets: idx === 6 ? 3 : 0,
  }));
  const hiccup = buildVoipMosTrend(hiccupSamples);
  assert.equal(hiccup.mosPattern, 'transient_hiccup');
  assert.ok(hiccup.degradedWindows >= 1);
  assert.ok(hiccup.minMosScore < 3.6);
  assert.ok(hiccup.mosTimeline[hiccup.mosTimeline.length - 1].mosScore >= 4.0);

  // 3. Chronic degradation: sustained packet loss & high jitter across session
  const chronicSamples = Array.from({ length: 12 }, (_, idx) => ({
    observedAt: iso(idx * 20),
    intervalMs: idx % 2 === 0 ? 80 : 20,
    jitterMs: 65,
    lostPackets: idx % 2 === 0 ? 2 : 0,
  }));
  const chronic = buildVoipMosTrend(chronicSamples);
  assert.equal(chronic.mosPattern, 'chronic_degradation');
  assert.ok(chronic.degradedWindows >= Math.ceil(chronic.mosTimeline.length * 0.5));
  assert.ok(chronic.maxMosScore < 3.6);
});

test('VoIP signaling dissectors recognize SIP, H.323, and MGCP and circular pack lays out non-overlapping area-proportional circles', () => {
  const h323 = analyzeProtocol({
    observedAt: '2026-11-28T14:00:00Z',
    srcIp: '10.33.24.10',
    dstIp: '198.51.100.30',
    srcPort: 1720,
    dstPort: 50120,
    transport: 'TCP',
    dissectorProtocol: 'H.323',
    packetLength: 312,
  });
  assert.equal(h323.protocol, 'H.323');
  assert.equal(h323.protocolRole, 'voip_signaling');
  assert.equal(h323.dissectorConfirmed, true);

  const mgcp = analyzeProtocol({
    observedAt: '2026-11-28T14:00:01Z',
    srcIp: '10.33.24.11',
    dstIp: '198.51.100.31',
    srcPort: 2427,
    dstPort: 2727,
    transport: 'UDP',
    dissectorProtocol: 'MGCP',
    packetLength: 196,
  });
  assert.equal(mgcp.protocol, 'MGCP');
  assert.equal(mgcp.protocolRole, 'voip_signaling');
  assert.equal(mgcp.dissectorConfirmed, true);

  // Empty edge case
  const emptyPack = packVoipSignalingCircles([
    { protocol: 'RTP', totalObservations: 50, protocolRole: 'media_transport' },
    { protocol: 'TLS', totalObservations: 80, protocolRole: 'encrypted_transport' },
  ]);
  assert.equal(emptyPack.circles.length, 0);
  assert.equal(emptyPack.totalSignalingPackets, 0);

  // Single signaling protocol edge case
  const singlePack = packVoipSignalingCircles([
    { protocol: 'SIP', totalObservations: 40, confirmedCount: 38, heuristicCount: 2, protocolRole: 'voip_signaling' },
  ]);
  assert.equal(singlePack.circles.length, 1);
  assert.equal(singlePack.circles[0].sharePct, 100);
  assert.equal(singlePack.dominantProtocol, 'SIP');

  // Multi-protocol pack (SIP, H.323 + H225 alias merge, MGCP, SDP, RTP ignored)
  const pack = packVoipSignalingCircles([
    { protocol: 'SIP', totalObservations: 100, confirmedCount: 95, heuristicCount: 5, lastSeenAt: '2026-11-28T14:05:00Z' },
    { protocol: 'H.323', totalObservations: 35, confirmedCount: 35, heuristicCount: 0, lastSeenAt: '2026-11-28T14:04:00Z' },
    { protocol: 'H225', totalObservations: 15, confirmedCount: 15, heuristicCount: 0, lastSeenAt: '2026-11-28T14:04:30Z' },
    { protocol: 'MGCP', totalObservations: 25, confirmedCount: 25, heuristicCount: 0, lastSeenAt: '2026-11-28T14:03:00Z' },
    { protocol: 'SDP', totalObservations: 25, confirmedCount: 25, heuristicCount: 0, lastSeenAt: '2026-11-28T14:02:00Z' },
    { protocol: 'RTP', totalObservations: 400, confirmedCount: 400, heuristicCount: 0, protocolRole: 'media_transport' },
  ]);

  assert.equal(pack.totalSignalingPackets, 200);
  assert.equal(pack.protocolCount, 4);
  assert.equal(pack.dominantProtocol, 'SIP');
  assert.equal(pack.dominantSharePct, 50);
  assert.equal(pack.confirmedPct, 97.5);

  const sipCircle = pack.circles.find((c) => c.protocol === 'SIP')!;
  const h323Circle = pack.circles.find((c) => c.protocol === 'H.323')!;
  const mgcpCircle = pack.circles.find((c) => c.protocol === 'MGCP')!;

  assert.equal(h323Circle.packetCount, 50);
  assert.ok(sipCircle.r > h323Circle.r);
  assert.ok(h323Circle.r > mgcpCircle.r);

  // Verify zero circle overlaps and containment within outer canvas
  for (let i = 0; i < pack.circles.length; i++) {
    const a = pack.circles[i];
    assert.ok(a.x - a.r >= 0 && a.x + a.r <= pack.width);
    assert.ok(a.y - a.r >= 0 && a.y + a.r <= pack.height);
    for (let j = i + 1; j < pack.circles.length; j++) {
      const b = pack.circles[j];
      const dist = Math.hypot(a.x - b.x, a.y - b.y);
      assert.ok(dist >= a.r + b.r - 0.1, `Expected ${a.protocol} and ${b.protocol} not to overlap (${dist} < ${a.r + b.r})`);
    }
  }
});

test('RTP codec mapper, sequence-based packet loss, and DNS-to-Flow VoIP attribution work end-to-end', () => {
  assert.equal(describeRtpPayloadType(0), 'G.711 PCMU');
  assert.equal(describeRtpPayloadType(8), 'G.711 PCMA');
  assert.equal(describeRtpPayloadType(111), 'Opus / WebRTC');
  assert.equal(sanitizeRtpSsrc('1a2b3c4d'), '0x1a2b3c4d');

  // Exact RTP sequence loss even with steady 20ms arrival intervals
  const base = Date.parse('2026-11-28T15:00:00.000Z');
  const seqReport = analyzeRtpJitter([
    { observedAt: new Date(base).toISOString(), sensorName: 'S1', srcIp: '10.0.0.5', srcPort: 16384, dstIp: '198.51.100.90', dstPort: 16386, protocol: 'RTP', packetLength: 180, rtpSeq: 100, rtpSsrc: '0x00a1b2c3', rtpPayloadType: 111 },
    { observedAt: new Date(base + 20).toISOString(), sensorName: 'S1', srcIp: '10.0.0.5', srcPort: 16384, dstIp: '198.51.100.90', dstPort: 16386, protocol: 'RTP', packetLength: 180, rtpSeq: 101, rtpSsrc: '0x00a1b2c3', rtpPayloadType: 111 },
    { observedAt: new Date(base + 40).toISOString(), sensorName: 'S1', srcIp: '10.0.0.5', srcPort: 16384, dstIp: '198.51.100.90', dstPort: 16386, protocol: 'RTP', packetLength: 180, rtpSeq: 105, rtpSsrc: '0x00a1b2c3', rtpPayloadType: 111 },
    { observedAt: new Date(base + 60).toISOString(), sensorName: 'S1', srcIp: '10.0.0.5', srcPort: 16384, dstIp: '198.51.100.90', dstPort: 16386, protocol: 'RTP', packetLength: 180, rtpSeq: 106, rtpSsrc: '0x00a1b2c3', rtpPayloadType: 111 },
  ]);
  assert.equal(seqReport.streams.length, 1);
  assert.equal(seqReport.streams[0].lossMethod, 'sequence');
  assert.equal(seqReport.streams[0].estimatedLostPackets, 3);
  assert.equal(seqReport.streams[0].codecLabel, 'Opus / WebRTC');
  assert.equal(seqReport.streams[0].ssrc, '0x00a1b2c3');

  // DNS-to-Flow attribution classifies SNI-less UDP media flow using observed DNS cache
  const opaqueUdp = {
    observedAt: new Date(base + 80).toISOString(),
    srcIp: '10.0.0.5',
    dstIp: '170.114.52.2',
    srcPort: 54000,
    dstPort: 8801,
    transport: 'UDP',
    dissectorProtocol: 'UDP',
    packetLength: 240,
  };
  const protoUdp = analyzeProtocol(opaqueUdp);
  const unattr = classifyApplication(opaqueUdp, protoUdp, null, null);
  assert.equal(unattr.appName, 'Unclassified');
  const attr = classifyApplication(opaqueUdp, protoUdp, null, 'zoom.us');
  assert.equal(attr.appName, 'Zoom');
  assert.equal(attr.category, 'voip_video');
  assert.equal(attr.confidence, 'MEDIUM');
  assert.ok(attr.evidenceSource.includes('DNS-to-Flow cache'));
});

test('Traffic cadence & burst fingerprinting classifies encrypted voice calls, video streams, and text chat', () => {
  const base = Date.parse('2026-11-28T16:00:00.000Z');
  const iso = (ms: number) => new Date(base + ms).toISOString();

  // Empty & short-flow edge case
  const empty = buildTrafficFingerprints([
    {
      observedAt: iso(0),
      sensorName: 'Edge-01',
      srcIp: '10.0.0.1',
      srcPort: 5000,
      dstIp: '198.51.100.1',
      dstPort: 5001,
      transport: 'UDP',
      protocol: 'UDP',
      packetLength: 200,
    },
  ]);
  assert.equal(empty.totalAnalyzedFlows, 0);

  // 1. Voice call: bidirectional steady 20ms pacing, small 180B payload
  const voiceSamples = Array.from({ length: 8 }, (_, idx) => ({
    observedAt: iso(idx * 20),
    sensorName: 'Edge-01',
    srcIp: idx % 2 === 0 ? '10.0.0.10' : '157.240.22.53',
    srcPort: idx % 2 === 0 ? 50010 : 3478,
    dstIp: idx % 2 === 0 ? '157.240.22.53' : '10.0.0.10',
    dstPort: idx % 2 === 0 ? 3478 : 50010,
    transport: 'UDP',
    protocol: 'SRTP',
    packetLength: 184,
    appLabel: 'WhatsApp',
  }));

  // 2. Video call: bidirectional bursty high-MTU UDP frames (~1180B every 25ms)
  const videoSamples = Array.from({ length: 8 }, (_, idx) => ({
    observedAt: iso(idx * 25),
    sensorName: 'Edge-01',
    srcIp: idx % 2 === 0 ? '10.0.0.11' : '170.114.52.2',
    srcPort: idx % 2 === 0 ? 51000 : 8801,
    dstIp: idx % 2 === 0 ? '170.114.52.2' : '10.0.0.11',
    dstPort: idx % 2 === 0 ? 8801 : 51000,
    transport: 'UDP',
    protocol: 'UDP',
    packetLength: idx % 3 === 0 ? 1240 : 960,
    appLabel: 'Zoom',
  }));

  // 3. Text chat: interactive sparse TCP / MTProto bursts (250-900ms variable gaps, small frames)
  const chatOffsets = [0, 320, 740, 1450, 2100, 3250];
  const chatSamples = chatOffsets.map((off, idx) => ({
    observedAt: iso(off),
    sensorName: 'Edge-01',
    srcIp: idx % 2 === 0 ? '10.0.0.12' : '149.154.167.91',
    srcPort: idx % 2 === 0 ? 54321 : 443,
    dstIp: idx % 2 === 0 ? '149.154.167.91' : '10.0.0.12',
    dstPort: idx % 2 === 0 ? 443 : 54321,
    transport: 'TCP',
    protocol: 'TLS',
    packetLength: idx % 2 === 0 ? 220 : 148,
    appLabel: 'Telegram',
  }));

  const summary = buildTrafficFingerprints([...voiceSamples, ...videoSamples, ...chatSamples]);
  assert.equal(summary.totalAnalyzedFlows, 3);
  assert.equal(summary.voiceCallFlows, 1);
  assert.equal(summary.videoCallFlows, 1);
  assert.equal(summary.textChatFlows, 1);

  const voice = summary.flows.find((f) => f.appLabel === 'WhatsApp')!;
  assert.equal(voice.behavior, 'voice_call');
  assert.equal(voice.bidirectionalRatio, 1);

  const video = summary.flows.find((f) => f.appLabel === 'Zoom')!;
  assert.equal(video.behavior, 'video_call');

  const chat = summary.flows.find((f) => f.appLabel === 'Telegram')!;
  assert.equal(chat.behavior, 'text_chat');
});

test('Unified CDR builder correlates SIP, STUN, and RTP into completed, one_way_media, and failed sessions', () => {
  const base = Date.parse('2026-11-28T17:00:00.000Z');
  const iso = (ms: number) => new Date(base + ms).toISOString();

  assert.equal(buildCallDetailRecords([]).totalCalls, 0);

  // Session 1: Completed audio call (INVITE -> STUN -> 200 OK -> bidirectional RTP -> BYE)
  const completedSession = [
    {
      observedAt: iso(0),
      sensorName: 'Edge-01',
      srcIp: '10.33.24.10',
      srcPort: 5060,
      dstIp: '198.51.100.70',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 540,
      appLabel: 'SIP / VoIP Infrastructure',
      sdpMedia: 'audio',
      sipCallIdHash: 'sha256_call_ok_01',
      protocolEvidence: 'TShark SIP signaling (method INVITE · SDP audio)',
    },
    {
      observedAt: iso(40),
      sensorName: 'Edge-01',
      srcIp: '10.33.24.10',
      srcPort: 53000,
      dstIp: '198.51.100.70',
      dstPort: 3478,
      transport: 'UDP',
      protocol: 'STUN',
      packetLength: 88,
      appLabel: 'SIP / VoIP Infrastructure',
      stunMessageType: 'Binding Request',
    },
    {
      observedAt: iso(180),
      sensorName: 'Edge-01',
      srcIp: '198.51.100.70',
      srcPort: 5060,
      dstIp: '10.33.24.10',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 480,
      appLabel: 'SIP / VoIP Infrastructure',
      sipCallIdHash: 'sha256_call_ok_01',
      protocolEvidence: 'TShark SIP signaling (status 200)',
    },
    ...[0, 1, 2, 3].map((idx) => ({
      observedAt: iso(200 + idx * 20),
      sensorName: 'Edge-01',
      srcIp: idx % 2 === 0 ? '10.33.24.10' : '198.51.100.70',
      srcPort: 16384,
      dstIp: idx % 2 === 0 ? '198.51.100.70' : '10.33.24.10',
      dstPort: 16384,
      transport: 'UDP',
      protocol: 'RTP',
      packetLength: 200,
      appLabel: 'SIP / VoIP Infrastructure',
      rtpSeq: 500 + Math.floor(idx / 2),
      rtpSsrc: idx % 2 === 0 ? '0x11112222' : '0x33334444',
      rtpPayloadType: 0,
      sipCallIdHash: 'sha256_call_ok_01',
    })),
    {
      observedAt: iso(2200),
      sensorName: 'Edge-01',
      srcIp: '10.33.24.10',
      srcPort: 5060,
      dstIp: '198.51.100.70',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 310,
      appLabel: 'SIP / VoIP Infrastructure',
      sipCallIdHash: 'sha256_call_ok_01',
      protocolEvidence: 'TShark SIP signaling (method BYE)',
    },
  ];

  // Session 2: One-way media call (SIP signaling + 5 unidirectional RTP packets)
  const oneWaySession = [
    {
      observedAt: iso(5000),
      sensorName: 'Edge-01',
      srcIp: '10.33.24.20',
      srcPort: 5060,
      dstIp: '203.0.113.80',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 520,
      sipCallIdHash: 'sha256_call_oneway_02',
      protocolEvidence: 'TShark SIP signaling (method INVITE)',
    },
    ...[0, 1, 2, 3, 4].map((idx) => ({
      observedAt: iso(5120 + idx * 20),
      sensorName: 'Edge-01',
      srcIp: '10.33.24.20',
      srcPort: 17000,
      dstIp: '203.0.113.80',
      dstPort: 17002,
      transport: 'UDP',
      protocol: 'SRTP',
      packetLength: 190,
      rtpSeq: 10 + idx,
      rtpPayloadType: 111,
      sipCallIdHash: 'sha256_call_oneway_02',
    })),
  ];

  // Session 3: Failed call (INVITE -> 486 Busy Here, no media)
  const failedSession = [
    {
      observedAt: iso(9000),
      sensorName: 'Edge-01',
      srcIp: '10.33.24.30',
      srcPort: 5060,
      dstIp: '203.0.113.99',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 510,
      sipCallIdHash: 'sha256_call_fail_03',
      protocolEvidence: 'TShark SIP signaling (method INVITE)',
    },
    {
      observedAt: iso(9090),
      sensorName: 'Edge-01',
      srcIp: '203.0.113.99',
      srcPort: 5060,
      dstIp: '10.33.24.30',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 390,
      sipCallIdHash: 'sha256_call_fail_03',
      protocolEvidence: 'TShark SIP signaling (status 486)',
    },
  ];

  const cdr = buildCallDetailRecords([...completedSession, ...oneWaySession, ...failedSession]);
  assert.equal(cdr.totalCalls, 3);
  assert.equal(cdr.completedCalls, 1);
  assert.equal(cdr.oneWayOrFailedCalls, 2);

  const ok = cdr.records.find((r) => r.sipCallIdHash === 'sha256_call_ok_01')!;
  assert.equal(ok.disposition, 'completed');
  assert.equal(ok.natPath, 'STUN ICE');
  assert.equal(ok.setupDelayMs, 180);
  assert.equal(ok.codecLabel, 'G.711 PCMU');
  assert.equal(ok.mediaType, 'audio');
  assert.ok(ok.mosScore !== null && ok.mosScore >= 4.0);

  const oneWay = cdr.records.find((r) => r.sipCallIdHash === 'sha256_call_oneway_02')!;
  assert.equal(oneWay.disposition, 'one_way_media');
  assert.equal(oneWay.natPath, 'Direct / LAN');

  const failed = cdr.records.find((r) => r.sipCallIdHash === 'sha256_call_fail_03')!;
  assert.equal(failed.disposition, 'failed');
  assert.equal(failed.mediaType, 'signaling_only');
});

test('VoIP security policy alert evaluator detects SIP failure spikes, REGISTER bursts, and one-way audio', () => {
  const now = Date.parse('2026-11-28T18:00:00.000Z');
  const iso = (offsetMs: number) => new Date(now + offsetMs).toISOString();

  const packets = [
    // 4 SIP 403/486 failure responses in last 60s
    ...[0, 1, 2, 3].map((i) => ({
      observedAt: iso(-30_000 + i * 1000),
      sensorName: 'SPAN-Gateway-01',
      srcIp: '203.0.113.10',
      srcPort: 5060,
      dstIp: '10.10.0.5',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 410,
      protocolEvidence: `TShark SIP signaling (status ${i % 2 === 0 ? '403' : '486'})`,
    })),
    // Stale SIP failure 20 minutes ago (outside 5m window)
    {
      observedAt: iso(-20 * 60_000),
      sensorName: 'SPAN-Gateway-01',
      srcIp: '203.0.113.10',
      srcPort: 5060,
      dstIp: '10.10.0.5',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 410,
      protocolEvidence: 'TShark SIP signaling (status 503)',
    },
    // 5 SIP REGISTER floods in last 60s
    ...[0, 1, 2, 3, 4].map((i) => ({
      observedAt: iso(-20_000 + i * 500),
      sensorName: 'SPAN-Gateway-01',
      srcIp: '198.51.100.250',
      srcPort: 5060,
      dstIp: '10.10.0.5',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 480,
      protocolEvidence: 'TShark SIP signaling (method REGISTER)',
    })),
    // One-way media session (INVITE + 4 unidirectional RTP packets)
    {
      observedAt: iso(-15_000),
      sensorName: 'SPAN-Gateway-01',
      srcIp: '10.10.0.22',
      srcPort: 5060,
      dstIp: '198.51.100.77',
      dstPort: 5060,
      transport: 'UDP',
      protocol: 'SIP',
      packetLength: 520,
      sipCallIdHash: 'oneway_sec_hash',
      protocolEvidence: 'TShark SIP signaling (method INVITE)',
    },
    ...[0, 1, 2, 3].map((i) => ({
      observedAt: iso(-14_900 + i * 20),
      sensorName: 'SPAN-Gateway-01',
      srcIp: '10.10.0.22',
      srcPort: 16384,
      dstIp: '198.51.100.77',
      dstPort: 16384,
      transport: 'UDP',
      protocol: 'RTP',
      packetLength: 200,
      rtpSeq: 200 + i,
      sipCallIdHash: 'oneway_sec_hash',
    })),
  ];

  const rules = [
    {
      id: 'r_fail',
      name: 'SIP Failures',
      ruleType: 'sip_failure_spike',
      threshold: 4,
      windowMinutes: 5,
      severity: 'critical' as const,
      enabled: true,
    },
    {
      id: 'r_reg',
      name: 'SIP Reg Flood',
      ruleType: 'sip_registration_burst',
      threshold: 5,
      windowMinutes: 5,
      severity: 'warning' as const,
      enabled: true,
    },
    {
      id: 'r_oneway',
      name: 'One-way Audio',
      ruleType: 'voip_one_way_media',
      threshold: 1,
      windowMinutes: 10,
      severity: 'warning' as const,
      enabled: true,
    },
  ];

  const alerts = evaluateVoipPolicyAlerts(packets, rules, [], now);
  assert.equal(alerts.length, 3);
  assert.ok(alerts.some((a) => a.ruleType === 'sip_failure_spike' && a.severity === 'critical'));
  assert.ok(alerts.some((a) => a.ruleType === 'sip_registration_burst'));
  assert.ok(alerts.some((a) => a.ruleType === 'voip_one_way_media'));

  // Deduplication prevents re-triggering already open alerts
  const deduped = evaluateVoipPolicyAlerts(
    packets,
    rules,
    alerts.map((a) => ({ ruleId: a.ruleId, description: a.description, status: 'open' })),
    now
  );
  assert.equal(deduped.length, 0);
});

test('Geospatial MOS Heatmap aggregates origin/destination VoIP quality onto located regions and excludes private IPs', () => {
  const streams = [
    {
      streamKey: 's-de',
      sensorName: 'Edge-EU',
      protocol: 'RTP',
      srcIp: '10.10.0.15/32',
      srcPort: 16384,
      dstIp: '185.20.10.5',
      dstPort: 18000,
      packetCount: 120,
      avgJitterMs: 3.1,
      maxJitterMs: 6.2,
      latestJitterMs: 2.8,
      instabilityCount: 0,
      estimatedLostPackets: 0,
      packetLossPct: 0,
      nominalPacingMs: 20,
      lossMethod: 'sequence' as const,
      mosScore: 4.38,
      rFactor: 91.5,
      mosRating: 'excellent' as const,
      effectiveLatencyMs: 36.2,
      mosPattern: 'healthy' as const,
      minMosScore: 4.32,
      maxMosScore: 4.41,
      degradedWindows: 0,
      mosTimeline: [],
      status: 'stable' as const,
      firstSeenAt: '2026-11-30T01:00:00.000Z',
      lastSeenAt: '2026-11-30T01:01:00.000Z',
      points: [],
    },
    {
      streamKey: 's-sg-us',
      sensorName: 'Edge-APAC',
      protocol: 'SRTP',
      srcIp: '103.21.244.10',
      srcPort: 20000,
      dstIp: '8.8.4.4',
      dstPort: 22000,
      packetCount: 80,
      avgJitterMs: 48.0,
      maxJitterMs: 92.0,
      latestJitterMs: 55.0,
      instabilityCount: 4,
      estimatedLostPackets: 8,
      packetLossPct: 9.09,
      nominalPacingMs: 20,
      lossMethod: 'sequence' as const,
      mosScore: 2.42,
      rFactor: 45.2,
      mosRating: 'bad' as const,
      effectiveLatencyMs: 126.0,
      mosPattern: 'chronic_degradation' as const,
      minMosScore: 2.1,
      maxMosScore: 2.7,
      degradedWindows: 3,
      mosTimeline: [],
      status: 'unstable' as const,
      firstSeenAt: '2026-11-30T01:02:00.000Z',
      lastSeenAt: '2026-11-30T01:03:00.000Z',
      points: [],
    },
  ];

  const intelMap = {
    '185.20.10.5': {
      ip: '185.20.10.5',
      ipVersion: 4,
      isPublic: true,
      asn: 'AS3320',
      isp: 'Deutsche Telekom AG',
      orgName: 'DTAG Frankfurt SBC',
      countryCode: 'DE',
      countryName: 'Germany',
      city: 'Frankfurt',
      latitude: 50.1109,
      longitude: 8.6821,
      providerSource: 'ipwho.is',
      lastRefreshedAt: '2026-11-30T01:00:00.000Z',
    },
    '103.21.244.10': {
      ip: '103.21.244.10',
      ipVersion: 4,
      isPublic: true,
      asn: 'AS13335',
      isp: 'Cloudflare APAC',
      orgName: 'SG Media Relay',
      countryCode: 'SG',
      countryName: 'Singapore',
      city: 'Singapore',
      latitude: 1.3521,
      longitude: 103.8198,
      providerSource: 'ipwho.is',
      lastRefreshedAt: '2026-11-30T01:00:00.000Z',
    },
    '8.8.4.4': {
      ip: '8.8.4.4',
      ipVersion: 4,
      isPublic: true,
      asn: 'AS15169',
      isp: 'Google LLC',
      orgName: 'US East Relay',
      countryCode: 'US',
      countryName: 'United States',
      city: 'Ashburn',
      latitude: 39.0438,
      longitude: -77.4874,
      providerSource: 'ipwho.is',
      lastRefreshedAt: '2026-11-30T01:00:00.000Z',
    },
  };

  const all = buildVoipGeoMosHeatmap(streams, intelMap, 'all');
  assert.equal(all.totalPublicEndpoints, 3);
  assert.equal(all.geolocatedEndpoints, 3);
  assert.equal(all.geolocatedStreams, 2);
  assert.equal(all.nodes.length, 3);
  assert.equal(all.corridors.length, 1);
  assert.equal(all.corridors[0].originLabel, 'Singapore, Singapore');
  assert.equal(all.corridors[0].destLabel, 'Ashburn, United States');
  assert.equal(all.corridors[0].heatSeverity, 'critical');
  // Worst-MOS-first ranking puts Singapore/US (2.42) ahead of Germany (4.38)
  assert.equal(all.regions[all.regions.length - 1].countryName, 'Germany');
  assert.equal(all.regions[all.regions.length - 1].heatSeverity, 'healthy');
  assert.equal(all.degradedRegionsCount, 2);

  // Origin-only scope excludes 10.10.0.15/32 (private) and destination-only IPs
  const originOnly = buildVoipGeoMosHeatmap(streams, intelMap, 'origin');
  assert.equal(originOnly.geolocatedEndpoints, 1);
  assert.equal(originOnly.nodes[0].countryCode, 'SG');
  assert.equal(originOnly.nodes[0].endpoints[0].roles[0], 'origin');

  // Destination-only scope sees both DE and US
  const destOnly = buildVoipGeoMosHeatmap(streams, intelMap, 'destination');
  assert.equal(destOnly.geolocatedEndpoints, 2);
  assert.equal(destOnly.worstRegion?.countryCode, 'US');
});

test('Protocol filter builds searchable common/observed options and filters TCP, UDP, HTTPS, and DNS accurately', () => {
  const summary: ProtocolSummaryItem[] = [
    {
      protocol: 'DNS',
      protocolRole: 'network_control',
      totalObservations: 15,
      confirmedCount: 15,
      heuristicCount: 0,
      lastSeenAt: '2026-11-30T01:00:00Z',
      transports: ['UDP', 'TCP'],
      port443Count: 0,
      transportCounts: {
        UDP: { totalObservations: 12, confirmedCount: 12, heuristicCount: 0 },
        TCP: { totalObservations: 3, confirmedCount: 3, heuristicCount: 0 },
      },
    },
    {
      protocol: 'TLS',
      protocolRole: 'encrypted_transport',
      totalObservations: 24,
      confirmedCount: 24,
      heuristicCount: 0,
      lastSeenAt: '2026-11-30T01:01:00Z',
      transports: ['TCP'],
      port443Count: 20,
      transportCounts: {
        TCP: { totalObservations: 24, confirmedCount: 24, heuristicCount: 0 },
      },
    },
    {
      protocol: 'SIP',
      protocolRole: 'voip_signaling',
      totalObservations: 8,
      confirmedCount: 8,
      heuristicCount: 0,
      lastSeenAt: '2026-11-30T01:02:00Z',
      transports: ['UDP'],
      port443Count: 0,
      transportCounts: {
        UDP: { totalObservations: 8, confirmedCount: 8, heuristicCount: 0 },
      },
    },
  ];

  const recent = [
    {
      id: 'r1',
      protocol: 'DNS',
      protocolRole: 'network_control',
      dissectorConfirmed: 1,
      evidence: 'DNS query example.com',
      observedAt: '2026-11-30T01:00:00Z',
      sensorName: 'S1',
      srcIp: '10.0.0.2',
      dstIp: '8.8.8.8',
      srcPort: 52100,
      dstPort: 53,
      transport: 'UDP',
    },
    {
      id: 'r2',
      protocol: 'TLS',
      protocolRole: 'encrypted_transport',
      dissectorConfirmed: 1,
      evidence: 'TLS ClientHello SNI (api.example.com)',
      observedAt: '2026-11-30T01:01:00Z',
      sensorName: 'S1',
      srcIp: '10.0.0.2',
      dstIp: '93.184.216.34',
      srcPort: 53111,
      dstPort: 443,
      transport: 'TCP',
    },
    {
      id: 'r3',
      protocol: 'SIP',
      protocolRole: 'voip_signaling',
      dissectorConfirmed: 1,
      evidence: 'SIP INVITE',
      observedAt: '2026-11-30T01:02:00Z',
      sensorName: 'S1',
      srcIp: '10.0.0.2',
      dstIp: '198.51.100.10',
      srcPort: 5060,
      dstPort: 5060,
      transport: 'UDP',
    },
  ];

  const allOptions = buildProtocolDropdownOptions(summary, recent, '');
  assert.deepEqual(
    allOptions.slice(0, 4).map((o) => o.protocol),
    ['TCP', 'UDP', 'HTTPS', 'DNS']
  );
  assert.equal(allOptions.find((o) => o.protocol === 'TCP')?.observationCount, 27);
  assert.equal(allOptions.find((o) => o.protocol === 'UDP')?.observationCount, 20);
  assert.equal(allOptions.find((o) => o.protocol === 'HTTPS')?.observationCount, 24);
  assert.equal(allOptions.find((o) => o.protocol === 'DNS')?.observationCount, 15);
  assert.ok(allOptions.some((o) => o.category === 'observed' && o.protocol === 'SIP'));

  // Search filtering narrows by protocol name and alias (e.g., "443" -> HTTPS, "sip" -> SIP)
  const searchHttps = buildProtocolDropdownOptions(summary, recent, '443');
  assert.equal(searchHttps.length, 1);
  assert.equal(searchHttps[0].protocol, 'HTTPS');

  const searchSip = buildProtocolDropdownOptions(summary, recent, 'sip');
  assert.equal(searchSip.length, 1);
  assert.equal(searchSip[0].protocol, 'SIP');

  // Filtering summary & recent by TCP projects scoped counts (3 DNS over TCP + 24 TLS over TCP)
  const tcpSummary = summary
    .filter((s) => matchesProtocolSummary(s, 'TCP'))
    .map((s) => projectProtocolSummaryRow(s, 'TCP'));
  assert.equal(tcpSummary.length, 2);
  assert.equal(tcpSummary.find((s) => s.protocol === 'DNS')?.totalObservations, 3);
  assert.equal(tcpSummary.find((s) => s.protocol === 'TLS')?.totalObservations, 24);
  assert.equal(recent.filter((r) => matchesProtocolRecent(r, 'TCP')).length, 1);

  // Filtering by HTTPS isolates TLS/443 rows
  const httpsSummary = summary.filter((s) => matchesProtocolSummary(s, 'HTTPS'));
  assert.deepEqual(
    httpsSummary.map((s) => s.protocol),
    ['TLS']
  );
  assert.deepEqual(
    recent.filter((r) => matchesProtocolRecent(r, 'HTTPS')).map((r) => r.id),
    ['r2']
  );

  // Filtering by DNS hides non-VoIP RTP sections
  assert.equal(isVoipSectionVisibleForProtocol('DNS'), false);
  assert.equal(isVoipSectionVisibleForProtocol('HTTPS'), false);
  assert.equal(isVoipSectionVisibleForProtocol('UDP'), true);
  assert.equal(isVoipSectionVisibleForProtocol('SIP'), true);
  assert.equal(isVoipSectionVisibleForProtocol(''), true);
});

test('buildProtocolAnalysisJsonReport summarizes active filtered protocols with packet counts and byte volumes', () => {
  const summary: ProtocolSummaryItem[] = [
    {
      protocol: 'DNS',
      protocolRole: 'network_control',
      totalObservations: 15,
      confirmedCount: 15,
      heuristicCount: 0,
      totalBytes: 1320,
      lastSeenAt: '2026-11-30T01:00:00Z',
      transports: ['UDP', 'TCP'],
      port443Count: 0,
      transportCounts: {
        UDP: { totalObservations: 12, confirmedCount: 12, heuristicCount: 0, totalBytes: 960 },
        TCP: { totalObservations: 3, confirmedCount: 3, heuristicCount: 0, totalBytes: 360 },
      },
    },
    {
      protocol: 'TLS',
      protocolRole: 'encrypted_transport',
      totalObservations: 24,
      confirmedCount: 24,
      heuristicCount: 0,
      totalBytes: 18400,
      lastSeenAt: '2026-11-30T01:01:00Z',
      transports: ['TCP'],
      port443Count: 20,
      transportCounts: {
        TCP: { totalObservations: 24, confirmedCount: 24, heuristicCount: 0, totalBytes: 18400 },
      },
    },
    {
      protocol: 'SIP',
      protocolRole: 'voip_signaling',
      totalObservations: 8,
      confirmedCount: 8,
      heuristicCount: 0,
      totalBytes: 4160,
      lastSeenAt: '2026-11-30T01:02:00Z',
      transports: ['UDP'],
      port443Count: 0,
      transportCounts: {
        UDP: { totalObservations: 8, confirmedCount: 8, heuristicCount: 0, totalBytes: 4160 },
      },
    },
  ];

  // Unfiltered report totals all active protocols
  const fullReport = buildProtocolAnalysisJsonReport({
    protocols: summary,
    roleFilter: 'all',
    selectedProtocol: '',
    generatedAt: '2026-11-30T02:00:00Z',
  });
  assert.equal(fullReport.reportType, 'packetscope_protocol_analysis');
  assert.equal(fullReport.generatedAt, '2026-11-30T02:00:00Z');
  assert.deepEqual(fullReport.filters, { roleFilter: 'all', selectedProtocol: null });
  assert.deepEqual(fullReport.totals, {
    activeProtocolsCount: 3,
    totalPackets: 47,
    totalBytes: 23880,
    confirmedPackets: 47,
    heuristicPackets: 0,
  });
  assert.equal(fullReport.protocols.length, 3);

  // Scoped transport filter (TCP) projects both packet count and totalBytes per protocol
  const tcpFiltered = summary
    .filter((s) => matchesProtocolSummary(s, 'TCP'))
    .map((s) => projectProtocolSummaryRow(s, 'TCP'));

  const tcpReport = buildProtocolAnalysisJsonReport({
    protocols: tcpFiltered,
    roleFilter: 'core',
    selectedProtocol: 'TCP',
    generatedAt: '2026-11-30T02:01:00Z',
  });
  assert.deepEqual(tcpReport.filters, { roleFilter: 'core', selectedProtocol: 'TCP' });
  assert.deepEqual(tcpReport.totals, {
    activeProtocolsCount: 2,
    totalPackets: 27,
    totalBytes: 18760,
    confirmedPackets: 27,
    heuristicPackets: 0,
  });
  assert.deepEqual(
    tcpReport.protocols.map((p) => ({
      protocol: p.protocol,
      totalPackets: p.totalPackets,
      totalBytes: p.totalBytes,
      transports: p.transports,
    })),
    [
      { protocol: 'DNS', totalPackets: 3, totalBytes: 360, transports: ['TCP'] },
      { protocol: 'TLS', totalPackets: 24, totalBytes: 18400, transports: ['TCP'] },
    ]
  );
});

test('buildLast60MinutesVolumeSeries and mergeRealtimePacketsInto60mSeries produce 60 dense minute buckets with spike tracking', () => {
  const nowMs = Date.parse('2026-12-01T09:30:15.000Z');
  const spikeBucket = '2026-12-01T09:25';
  const series = buildLast60MinutesVolumeSeries(
    [{ minuteBucket: spikeBucket, packets: 42, bytes: 18400 }],
    nowMs
  );

  assert.equal(series.length, 60);
  assert.equal(series[0].label, '08:31');
  assert.equal(series[59].label, '09:30');
  const spikePt = series.find((pt) => pt.label === '09:25')!;
  assert.equal(spikePt.packets, 42);
  assert.equal(spikePt.bytes, 18400);
  assert.equal(series.filter((pt) => pt.packets === 0).length, 59);

  const merged = mergeRealtimePacketsInto60mSeries(
    series,
    [
      { observedAt: '2026-12-01T09:30:05.000Z', packetLength: 512 },
      { observedAt: '2026-12-01T09:30:12.000Z', packetLength: 256 },
    ],
    nowMs
  );
  assert.equal(merged[59].packets, 2);
  assert.equal(merged[59].bytes, 768);
});

test('formatTrafficFeedCsv formats and escapes up to 25 traffic items cleanly', () => {
  const items = Array.from({ length: 30 }, (_, idx) => ({
    id: `pkt_${idx}`,
    observedAt: `2026-12-01T09:00:${String(idx).padStart(2, '0')}.000Z`,
    sensorId: 'sns_1',
    sensorName: 'Edge "Core" Sensor',
    srcIp: `10.0.0.${idx + 1}/32`,
    srcPort: 5000 + idx,
    dstIp: '8.8.8.8',
    dstPort: 53,
    transport: 'UDP',
    protocol: 'DNS',
    appLabel: 'DNS Service',
    hostname: 'dns.google',
    packetLength: 96,
    confidence: 'HIGH' as const,
    detectionMethod: 'Dissector DNS',
  }));

  const csv = formatTrafficFeedCsv(items, 25);
  const lines = csv.split('\n');
  assert.equal(lines.length, 26); // 1 header + 25 rows
  assert.ok(lines[1].includes('"Edge ""Core"" Sensor"'));
  assert.ok(lines[1].includes('"10.0.0.1"'));
  assert.equal(lines[1].includes('/32'), false);
});

test('parseGeoProviderPayload parses country, region, city, coordinates, ISP, and org across providers', () => {
  const p1 = parseGeoProviderPayload('ipwho.is', {
    success: true,
    country_code: 'DE',
    country: 'Germany',
    region: 'Hesse',
    city: 'Frankfurt am Main',
    latitude: 50.1109,
    longitude: 8.6821,
    connection: { asn: 3320, isp: 'Deutsche Telekom AG', org: 'DTAG Frankfurt' },
  });
  assert.equal(p1?.countryName, 'Germany');
  assert.equal(p1?.region, 'Hesse');
  assert.equal(p1?.city, 'Frankfurt am Main');
  assert.equal(p1?.latitude, 50.1109);
  assert.equal(p1?.asn, 'AS3320');

  const p2 = parseGeoProviderPayload('ip-api.com', {
    status: 'success',
    countryCode: 'US',
    country: 'United States',
    regionName: 'Virginia',
    city: 'Ashburn',
    lat: 39.0438,
    lon: -77.4874,
    isp: 'Google LLC',
    org: 'Google Public DNS',
    as: 'AS15169 Google LLC',
  });
  assert.equal(p2?.region, 'Virginia');
  assert.equal(p2?.asn, 'AS15169');
  assert.equal(p2?.orgName, 'Google Public DNS');

  const p3 = parseGeoProviderPayload('ipapi.co', {
    country_code: 'JP',
    country_name: 'Japan',
    region: 'Tokyo',
    city: 'Tokyo',
    latitude: 35.6895,
    longitude: 139.6917,
    asn: 'AS2516',
    org: 'KDDI Corporation',
  });
  assert.equal(p3?.region, 'Tokyo');
  assert.equal(p3?.city, 'Tokyo');
  assert.equal(p3?.asn, 'AS2516');
});

test('TLS fingerprint classifier & aggregator identifies JA3/JA4 stacks and tracks ECH/missing SNI', () => {
  const sig = classifyTlsFingerprint({
    ja3: 'cd08e31494f9531f560d64c695473da9',
    ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
    alpn: 'h2',
  });
  assert.ok(sig);
  assert.equal(sig.clientFamily, 'Chromium / BoringSSL Stack');
  assert.equal(sig.category, 'browser');

  const summary = aggregateTlsFingerprints([
    {
      tlsJa3: 'cd08e31494f9531f560d64c695473da9',
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      tlsAlpn: 'h2',
      tlsCipherSuite: 'TLS_AES_128_GCM_SHA256',
      tlsVersion: 'TLS 1.3',
      tlsSni: null,
      appLabel: 'Zoom Video',
      packetLength: 240,
      observedAt: '2026-11-30T10:00:00.000Z',
    },
    {
      tlsJa3: 'cd08e31494f9531f560d64c695473da9',
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      tlsAlpn: 'h2',
      tlsCipherSuite: 'TLS_AES_128_GCM_SHA256',
      tlsVersion: 'TLS 1.3',
      tlsSni: 'us06web.zoom.us',
      appLabel: 'Zoom Video',
      packetLength: 310,
      observedAt: '2026-11-30T10:01:00.000Z',
    },
    {
      tlsJa3: null,
      tlsJa4: 'q13d0312h3_55b375c5d22e_06cda9e17597',
      tlsAlpn: 'h3',
      tlsCipherSuite: null,
      tlsVersion: 'QUIC v1',
      tlsSni: 'meet.google.com',
      appLabel: 'Google Meet',
      packetLength: 420,
      observedAt: '2026-11-30T10:02:00.000Z',
    },
  ]);

  assert.equal(summary.totalTlsPackets, 3);
  assert.equal(summary.fingerprintedPackets, 3);
  assert.equal(summary.echOrNoSniPackets, 1);
  assert.equal(summary.uniqueFingerprints, 2);
  assert.equal(summary.alpnDistribution[0].alpn, 'h2');
  assert.equal(summary.alpnDistribution[0].packets, 2);
  assert.equal(summary.fingerprints[0].sniMissingCount, 1);
  assert.equal(summary.fingerprints[0].sampleSni, 'us06web.zoom.us');
});

test('Metadata anomaly detector flags port scan sweeps, C2 beaconing, high-entropy DNS, and unusual ASNs', () => {
  const baseMs = Date.parse('2026-11-30T12:00:00.000Z');

  // 1. Port scan sweep across 14 ports
  const scanPackets = Array.from({ length: 14 }, (_, idx) => ({
    observedAt: new Date(baseMs + idx * 200).toISOString(),
    srcIp: '10.20.0.55',
    dstIp: '10.20.0.10',
    srcPort: 45000 + idx,
    dstPort: 20 + idx,
    transport: 'TCP',
    protocol: 'TCP',
  }));
  const scans = detectPortScanSweeps(scanPackets, 12);
  assert.equal(scans.length, 1);
  assert.equal(scans[0].distinctPorts, 14);
  assert.equal(scans[0].srcIp, '10.20.0.55');

  // 2. Periodic C2 beaconing every 30s (6 observations)
  const beaconPackets = Array.from({ length: 6 }, (_, idx) => ({
    observedAt: new Date(baseMs + idx * 30_000).toISOString(),
    srcIp: '10.20.0.99',
    dstIp: '142.250.190.46',
    srcPort: 51200 + idx,
    dstPort: 443,
    transport: 'TCP',
    protocol: 'TLS',
  }));
  const beacons = detectPeriodicBeaconing(beaconPackets, 6, 0.25);
  assert.equal(beacons.length, 1);
  assert.equal(beacons[0].meanIntervalSec, 30);
  assert.equal(beacons[0].regularityPct, 100);

  // 3. High-entropy DNS tunneling label
  const dnsPackets = [
    {
      observedAt: new Date(baseMs).toISOString(),
      srcIp: '10.20.0.42',
      dstIp: '8.8.8.8',
      srcPort: 53001,
      dstPort: 53,
      transport: 'UDP',
      protocol: 'DNS',
      dnsQuery: 'a8f3k9m2p7q4x1z6v0w5r2n8c4b7d9e1.exfil.example.com',
    },
    {
      observedAt: new Date(baseMs + 1000).toISOString(),
      srcIp: '10.20.0.42',
      dstIp: '8.8.8.8',
      srcPort: 53002,
      dstPort: 53,
      transport: 'UDP',
      protocol: 'DNS',
      dnsQuery: 'www.google.com',
    },
  ];
  const highEnt = detectHighEntropyDns(dnsPackets);
  assert.equal(highEnt.length, 1);
  assert.ok(highEnt[0].entropyBits >= 3.5);

  // 4. Unusual ASN/country shift outside US baseline
  const ipIntelMap = new Map<
    string,
    { asn: string | null; orgName: string | null; countryCode: string | null; countryName: string | null } | null
  >([
    ['8.8.8.8', { asn: 'AS15169', orgName: 'Google LLC', countryCode: 'US', countryName: 'United States' }],
    ['142.250.190.46', { asn: 'AS64512', orgName: 'Unusual Telecom', countryCode: 'KZ', countryName: 'Kazakhstan' }],
  ]);
  const asnReport = analyzeMetadataAnomalies([...scanPackets, ...beaconPackets, ...dnsPackets], ipIntelMap, new Set(['US']));
  assert.equal(asnReport.portScans.length, 1);
  assert.equal(asnReport.beaconing.length, 1);
  assert.equal(asnReport.highEntropyDns.length, 1);
  assert.equal(asnReport.unusualAsns.length, 1);
  assert.equal(asnReport.unusualAsns[0].countryCode, 'KZ');
});

test('Header-only capture parser decodes binary PCAP, Suricata eve.json, and Zeek logs without storing payloads', () => {
  // Build synthetic little-endian PCAP with 1 Ethernet + IPv4 + UDP port 53 DNS query frame
  const dnsName = Buffer.from([3, ...Buffer.from('api'), 7, ...Buffer.from('example'), 3, ...Buffer.from('org'), 0]);
  const dnsHeader = Buffer.alloc(12);
  dnsHeader.writeUInt16BE(0x1234, 0);
  dnsHeader.writeUInt16BE(0x0100, 2);
  dnsHeader.writeUInt16BE(1, 4); // QDCOUNT = 1
  const dnsQuestionTail = Buffer.from([0x00, 0x01, 0x00, 0x01]);
  const dnsPayload = Buffer.concat([dnsHeader, dnsName, dnsQuestionTail]);

  const udpHdr = Buffer.alloc(8);
  udpHdr.writeUInt16BE(54321, 0);
  udpHdr.writeUInt16BE(53, 2);
  udpHdr.writeUInt16BE(8 + dnsPayload.length, 4);

  const ipHdr = Buffer.alloc(20);
  ipHdr[0] = 0x45; // IPv4, IHL=5
  ipHdr.writeUInt16BE(20 + 8 + dnsPayload.length, 2);
  ipHdr[9] = 17; // UDP
  ipHdr.set([10, 10, 1, 25], 12); // src 10.10.1.25
  ipHdr.set([9, 9, 9, 9], 16); // dst 9.9.9.9

  const ethHdr = Buffer.alloc(14);
  ethHdr.writeUInt16BE(0x0800, 12); // IPv4

  const frame = Buffer.concat([ethHdr, ipHdr, udpHdr, dnsPayload]);

  const pcapGlobal = Buffer.alloc(24);
  pcapGlobal.writeUInt32LE(0xa1b2c3d4, 0);
  pcapGlobal.writeUInt16LE(2, 4);
  pcapGlobal.writeUInt16LE(4, 6);
  pcapGlobal.writeUInt32LE(65535, 16);
  pcapGlobal.writeUInt32LE(1, 20); // LINKTYPE_ETHERNET

  const recHdr = Buffer.alloc(16);
  recHdr.writeUInt32LE(1764500000, 0);
  recHdr.writeUInt32LE(0, 4);
  recHdr.writeUInt32LE(frame.length, 8);
  recHdr.writeUInt32LE(frame.length, 12);

  const pcapBuf = Buffer.concat([pcapGlobal, recHdr, frame]);
  const parsedPcap = detectAndParseCaptureFile(pcapBuf, 'test.pcap', 'auto');
  assert.equal(parsedPcap.format, 'pcap');
  assert.equal(parsedPcap.events.length, 1);
  assert.equal(parsedPcap.events[0].srcIp, '10.10.1.25');
  assert.equal(parsedPcap.events[0].dstIp, '9.9.9.9');
  assert.equal(parsedPcap.events[0].dnsQuery, 'api.example.org');
  assert.equal(parsedPcap.events[0].dissectorProtocol, 'DNS');

  // Suricata eve.json NDJSON
  const eveText = [
    JSON.stringify({
      timestamp: '2026-11-30T11:00:00.000Z',
      event_type: 'tls',
      src_ip: '10.10.1.30',
      src_port: 52100,
      dest_ip: '9.9.9.9',
      dest_port: 443,
      proto: 'TCP',
      tls: {
        sni: 'calls.zoom.us',
        version: 'TLS 1.3',
        alpn: ['h2'],
        ja3: { hash: 'cd08e31494f9531f560d64c695473da9' },
      },
    }),
  ].join('\n');
  const parsedEve = parseSuricataEveText(eveText);
  assert.equal(parsedEve.format, 'suricata_eve');
  assert.equal(parsedEve.events.length, 1);
  assert.equal(parsedEve.events[0].tlsSni, 'calls.zoom.us');
  assert.equal(parsedEve.events[0].tlsJa3, 'cd08e31494f9531f560d64c695473da9');
  assert.equal(parsedEve.events[0].tlsAlpn, 'h2');

  // Zeek TSV log
  const zeekText = [
    '#separator \\x09',
    '#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tquery\torig_ip_bytes',
    '1764500100.0\tCZeek1\t10.10.1.40\t53100\t8.8.8.8\t53\tudp\tmeet.google.com\t120',
  ].join('\n');
  const parsedZeek = parseZeekLogText(zeekText);
  assert.equal(parsedZeek.format, 'zeek_log');
  assert.equal(parsedZeek.events.length, 1);
  assert.equal(parsedZeek.events[0].dnsQuery, 'meet.google.com');
  assert.equal(parsedZeek.events[0].dissectorProtocol, 'DNS');
});

test('Topology graph builder, BPF validator, sensor health evaluator, and retention cutoff helpers behave accurately', () => {
  const intelMap = new Map([
    ['9.9.9.9', { asn: 'AS19281', orgName: 'Quad9', countryCode: 'US' }],
  ]);
  const graph = buildTopologyGraph(
    [
      { srcIp: '10.0.0.5', dstIp: '9.9.9.9', protocol: 'DNS', appLabel: 'Quad9 DNS', packetCount: 15, byteCount: 1800 },
      { srcIp: '10.0.0.5', dstIp: '10.0.0.10', protocol: 'SIP', appLabel: 'Asterisk SIP', packetCount: 5, byteCount: 2500 },
    ],
    intelMap
  );
  assert.equal(graph.internalHostsCount, 2);
  assert.equal(graph.externalEndpointsCount, 1);
  assert.equal(graph.edges.length, 2);
  assert.equal(graph.edges[0].isExternal, true);

  assert.equal(validateBpfFilter('udp port 53 or tcp port 443').valid, true);
  assert.equal(validateBpfFilter('udp port 53; rm -rf /').valid, false);

  const health = evaluateSensorHealth({
    packetsObserved: 950,
    packetsDropped: 50,
    ringBufferPct: 86,
    clockOffsetMs: 3200,
  });
  assert.equal(health.dropRatePct, 5);
  assert.equal(health.hasHighDropRate, true);
  assert.equal(health.hasHighRingBuffer, true);
  assert.equal(health.hasClockSkew, true);
  assert.equal(health.warnings.length, 3);

  const cutoffs = computeRetentionCutoffs(
    { packetEventsDays: 7, flowsDays: 14, stunEventsDays: 30, auditLogsDays: 90 },
    Date.parse('2026-12-01T00:00:00.000Z')
  );
  assert.equal(cutoffs.packetEventsBeforeIso, '2026-11-24T00:00:00.000Z');
  assert.equal(cutoffs.auditLogsBeforeIso, '2026-09-02T00:00:00.000Z');
});


