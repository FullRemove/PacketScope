import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { resetDbForTests } from './db/sqlite';
import { createPacketScopeApp } from '../../server';

function startTestServer() {
  resetDbForTests(':memory:');
  const app = createPacketScopeApp();
  const server = http.createServer(app);
  return new Promise<{ baseUrl: string; close: () => Promise<void> }>((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address() as any;
      resolve({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((res) => server.close(() => res())),
      });
    });
  });
}

async function apiJson(baseUrl: string, path: string, options: RequestInit = {}) {
  const res = await fetch(`${baseUrl}${path}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let json: any = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = text;
  }
  return { status: res.status, json };
}

test('PacketScope API: auth, sensor registration, ingestion, STUN/TURN decoding, IP formatting, and strict tenant isolation', async () => {
  const srv = await startTestServer();
  try {
    // 1. Health check
    const health = await apiJson(srv.baseUrl, '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.status, 'healthy');

    // 2. Register Organization A & Organization B operators
    const regA = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'admin-a@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'Org A Admin',
        organizationName: 'Org Alpha Corp',
      }),
    });
    assert.equal(regA.status, 201);
    const tokenA = regA.json.token;
    const orgAId = regA.json.organizations[0].id;

    const regB = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'admin-b@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'Org B Admin',
        organizationName: 'Org Beta LLC',
      }),
    });
    assert.equal(regB.status, 201);
    const tokenB = regB.json.token;
    const orgBId = regB.json.organizations[0].id;

    // 3. Register a sensor in Org A
    const createSensor = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
      body: JSON.stringify({ name: 'Win11-Edge-Sensor-01' }),
    });
    assert.equal(createSensor.status, 201);
    const rawSensorToken = createSensor.json.rawToken;
    const sensorId = createSensor.json.sensor.id;
    assert.ok(rawSensorToken.startsWith('ps_live_'));

    // 4. Reject invalid sensor tokens
    const badCheckIn = await apiJson(srv.baseUrl, '/api/agent/check-in', {
      method: 'POST',
      headers: { Authorization: 'Bearer ps_live_invalid_token_1234567890' },
      body: JSON.stringify({ captureRunning: true }),
    });
    assert.equal(badCheckIn.status, 401);

    // 5. Valid agent check-in updates heartbeat & interfaces
    const goodCheckIn = await apiJson(srv.baseUrl, '/api/agent/check-in', {
      method: 'POST',
      headers: { Authorization: `Bearer ${rawSensorToken}` },
      body: JSON.stringify({
        hostname: 'WIN11-NETOPS',
        osVersion: 'Windows 11 Pro 24H2',
        agentVersion: '1.4.0',
        activeInterface: 'Ethernet0',
        captureRunning: true,
        interfaceAvailable: true,
        interfaces: [{ name: 'Ethernet0', type: 'ethernet', ipAddress: '10.33.24.244/32' }],
      }),
    });
    assert.equal(goodCheckIn.status, 200);
    assert.equal(goodCheckIn.json.status, 'online');

    // 6. Ingest legitimate mixed traffic batch (STUN, TURN, DNS, TLS SNI, arbitrary UDP, CIDR-suffixed IP)
    const now = new Date().toISOString();
    const ingest = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${rawSensorToken}` },
      body: JSON.stringify({
        agentVersion: '1.4.0',
        events: [
          {
            eventUid: 'evt-1',
            observedAt: now,
            srcIp: '10.33.24.244/32',
            dstIp: '74.125.250.129',
            srcPort: 54001,
            dstPort: 19302,
            transport: 'UDP',
            dissectorProtocol: 'STUN',
            packetLength: 96,
            stunType: '0x0001',
            stunAttributes: 'USERNAME, PRIORITY, FINGERPRINT',
          },
          {
            eventUid: 'evt-2',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '52.114.77.22',
            srcPort: 54002,
            dstPort: 3478,
            transport: 'UDP',
            dissectorProtocol: 'STUN',
            packetLength: 148,
            stunType: '0x0003',
          },
          {
            eventUid: 'evt-3',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '157.240.22.53',
            srcPort: 54100,
            dstPort: 443,
            transport: 'TCP',
            dissectorProtocol: 'TLSv1.3',
            packetLength: 517,
            tlsSni: 'web.whatsapp.com',
          },
          {
            eventUid: 'evt-4',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '1.1.1.1',
            srcPort: 55110,
            dstPort: 53,
            transport: 'UDP',
            dissectorProtocol: 'DNS',
            packetLength: 78,
            dnsQuery: 'meet.google.com',
          },
          {
            eventUid: 'evt-5',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '203.0.113.50',
            srcPort: 56000,
            dstPort: 3478,
            transport: 'UDP',
            dissectorProtocol: 'UDP',
            packetLength: 120,
          },
          {
            eventUid: 'evt-voip-sip',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '198.51.100.20',
            srcPort: 5060,
            dstPort: 5060,
            transport: 'UDP',
            dissectorProtocol: 'SIP',
            packetLength: 610,
            sipMethod: 'INVITE',
          },
          {
            eventUid: 'evt-chat-slack',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '54.192.10.11',
            srcPort: 56101,
            dstPort: 443,
            transport: 'TCP',
            dissectorProtocol: 'TLSv1.3',
            packetLength: 420,
            tlsSni: 'wss-primary.slack.com',
          },
        ],
      }),
    });
    assert.equal(ingest.status, 200);
    assert.equal(ingest.json.accepted, 7);
    assert.equal(ingest.json.duplicates, 0);

    // Duplicate eventUid is idempotent
    const dupIngest = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${rawSensorToken}` },
      body: JSON.stringify({
        events: [
          {
            eventUid: 'evt-1',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '74.125.250.129',
            srcPort: 54001,
            dstPort: 19302,
            transport: 'UDP',
            dissectorProtocol: 'STUN',
            packetLength: 96,
            stunType: '0x0001',
          },
        ],
      }),
    });
    assert.equal(dupIngest.status, 200);
    assert.equal(dupIngest.json.accepted, 0);
    assert.equal(dupIngest.json.duplicates, 1);

    // 7. Verify Overview, VoIP/Chat breakdowns, & STUN/TURN counters + CIDR stripping
    const overview = await apiJson(srv.baseUrl, '/api/dashboard/overview', {
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(overview.status, 200);
    assert.equal(overview.json.kpis.packets24h, 7);
    assert.equal(overview.json.kpis.confirmedStunPackets, 1);
    assert.equal(overview.json.kpis.confirmedTurnPackets, 1);
    assert.equal(overview.json.kpis.activeSensors, 1);
    assert.equal(overview.json.voipAndChat.voipVideoPackets, 2);
    assert.equal(overview.json.voipAndChat.messagingChatPackets, 2);
    assert.equal(overview.json.voipAndChat.sipAndMediaPackets, 3);

    const appsRes = await apiJson(srv.baseUrl, '/api/applications', {
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(appsRes.status, 200);
    assert.equal(appsRes.json.categories.voipVideoPackets, 2);
    assert.equal(appsRes.json.categories.messagingChatPackets, 2);
    assert.equal(appsRes.json.categories.signalingPackets, 3);

    const baseMs = Date.parse(now);
    const rtpBatch = [0, 20, 40, 125, 145, 165].map((offset, idx) => ({
      eventUid: `evt-rtp-${idx}`,
      observedAt: new Date(baseMs + offset).toISOString(),
      srcIp: '10.33.24.244',
      dstIp: '198.51.100.20',
      srcPort: 16384,
      dstPort: 16386,
      transport: 'UDP',
      dissectorProtocol: 'RTP',
      packetLength: 214,
      rtpDetected: true,
    }));

    const rtpIngest = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${rawSensorToken}` },
      body: JSON.stringify({ agentVersion: '1.5.0', events: rtpBatch }),
    });
    assert.equal(rtpIngest.status, 200);
    assert.equal(rtpIngest.json.accepted, 6);

    const protosRes = await apiJson(srv.baseUrl, '/api/protocols', {
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(protosRes.status, 200);
    assert.equal(protosRes.json.commsSummary.voipSignalingPackets, 1);
    assert.equal(protosRes.json.commsSummary.natTraversalPackets, 2);
    assert.equal(protosRes.json.commsSummary.mediaTransportPackets, 6);
    assert.equal(protosRes.json.rtpJitter.totalStreams, 1);
    assert.equal(protosRes.json.rtpJitter.unstableStreams, 1);
    assert.ok(protosRes.json.rtpJitter.overallPeakJitterMs >= 65);
    assert.ok(protosRes.json.rtpJitter.streams[0].mosScore >= 1.0);
    assert.ok(protosRes.json.rtpJitter.streams[0].mosScore < 4.3);
    assert.ok(protosRes.json.rtpJitter.streams[0].packetLossPct > 0);
    assert.ok(Array.isArray(protosRes.json.rtpJitter.streams[0].mosTimeline));
    assert.ok(protosRes.json.rtpJitter.streams[0].mosTimeline.length >= 2);
    assert.ok(
      ['healthy', 'transient_hiccup', 'chronic_degradation'].includes(
        protosRes.json.rtpJitter.streams[0].mosPattern
      )
    );
    assert.ok(protosRes.json.latencyHeatmap.totalEndpoints >= 1);
    assert.ok(protosRes.json.latencyHeatmap.peakDelayMs >= 85);
    assert.equal(protosRes.json.latencyHeatmap.buckets.length, 12);

    // 7b. Automated VoIP MOS alert rule creation, immediate evaluation, deduplication, and cleanup
    const badMosRule = await apiJson(srv.baseUrl, '/api/alert-rules', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
      body: JSON.stringify({
        name: 'Invalid MOS Guard',
        ruleType: 'voip_mos_below',
        threshold: 4.9,
        severity: 'warning',
      }),
    });
    assert.equal(badMosRule.status, 400);

    const createMosRule = await apiJson(srv.baseUrl, '/api/alert-rules', {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
      body: JSON.stringify({
        name: 'VoIP Quality Floor 3.5',
        ruleType: 'voip_mos_below',
        threshold: 3.5,
        windowMinutes: 5,
        severity: 'critical',
      }),
    });
    assert.equal(createMosRule.status, 201);
    assert.equal(createMosRule.json.threshold, 3.5);
    assert.equal(createMosRule.json.alertsTriggered, 1);

    const alertsRes = await apiJson(srv.baseUrl, '/api/alerts', {
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(alertsRes.status, 200);
    assert.ok(
      alertsRes.json.items.some(
        (a: any) =>
          a.ruleId === createMosRule.json.id &&
          a.severity === 'critical' &&
          a.title.includes('3.50')
      )
    );

    // Cross-tenant cannot delete Org A rule
    const crossDelRule = await apiJson(srv.baseUrl, `/api/alert-rules/${createMosRule.json.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${tokenB}`, 'X-Organization-Id': orgBId },
    });
    assert.equal(crossDelRule.status, 404);

    // Update threshold & delete rule cleanly
    const patchRule = await apiJson(srv.baseUrl, `/api/alert-rules/${createMosRule.json.id}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
      body: JSON.stringify({ enabled: false, threshold: 3.2 }),
    });
    assert.equal(patchRule.status, 200);

    const delRule = await apiJson(srv.baseUrl, `/api/alert-rules/${createMosRule.json.id}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(delRule.status, 200);

    const traffic = await apiJson(srv.baseUrl, '/api/traffic', {
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(traffic.status, 200);
    assert.equal(traffic.json.total, 13);
    assert.ok(traffic.json.items.every((item: any) => !item.srcIp.includes('/32')));

    // 8. Tenant Isolation: Org B MUST NOT access Org A's data or sensors
    const crossOrgOverview = await apiJson(srv.baseUrl, '/api/dashboard/overview', {
      headers: { Authorization: `Bearer ${tokenB}`, 'X-Organization-Id': orgAId },
    });
    assert.equal(crossOrgOverview.status, 403);

    const orgBOverview = await apiJson(srv.baseUrl, '/api/dashboard/overview', {
      headers: { Authorization: `Bearer ${tokenB}`, 'X-Organization-Id': orgBId },
    });
    assert.equal(orgBOverview.status, 200);
    assert.equal(orgBOverview.json.kpis.packets24h, 0);

    const crossDeleteSensor = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${tokenB}`, 'X-Organization-Id': orgBId },
    });
    assert.equal(crossDeleteSensor.status, 404);

    // 8b. Authenticated operator offline queue.jsonl batch import & cross-tenant rejection
    const queueImport = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}/import-queue`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
      body: JSON.stringify({
        events: [
          {
            eventUid: 'queue-evt-1',
            observedAt: now,
            srcIp: '192.168.1.55/32',
            dstIp: '1.1.1.1',
            srcPort: 51200,
            dstPort: 443,
            transport: 'UDP',
            dissectorProtocol: 'QUIC',
            packetLength: 1200,
          },
        ],
      }),
    });
    assert.equal(queueImport.status, 200);
    assert.equal(queueImport.json.accepted, 1);

    const crossQueueImport = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}/import-queue`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${tokenB}`, 'X-Organization-Id': orgBId },
      body: JSON.stringify({
        events: [
          {
            eventUid: 'queue-evt-2',
            observedAt: now,
            srcIp: '192.168.1.55',
            dstIp: '1.1.1.1',
            transport: 'UDP',
            packetLength: 100,
          },
        ],
      }),
    });
    assert.equal(crossQueueImport.status, 404);

    // 9. Revoking sensor credential blocks subsequent ingestion
    const revoke = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${tokenA}`, 'X-Organization-Id': orgAId },
      body: JSON.stringify({ action: 'revoke' }),
    });
    assert.equal(revoke.status, 200);

    const postRevokeIngest = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${rawSensorToken}` },
      body: JSON.stringify({
        events: [
          {
            eventUid: 'evt-6',
            observedAt: now,
            srcIp: '10.33.24.244',
            dstIp: '8.8.8.8',
            transport: 'UDP',
            packetLength: 60,
          },
        ],
      }),
    });
    assert.equal(postRevokeIngest.status, 403);
  } finally {
    await srv.close();
  }
});

test('PacketScope API: /api/protocols aggregates SIP, H.323, and MGCP VoIP signaling distributions cleanly', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'voip-signaling@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'VoIP Operator',
        organizationName: 'Signaling Telemetry Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;

    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'Signaling-Edge-01' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;

    const baseMs = Date.now() - 10_000;
    const events = [
      ...Array.from({ length: 4 }, (_, idx) => ({
        eventUid: `sip-${idx}`,
        observedAt: new Date(baseMs + idx * 100).toISOString(),
        srcIp: '10.33.24.10',
        dstIp: '198.51.100.20',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipMethod: 'INVITE',
        packetLength: 620,
      })),
      ...Array.from({ length: 2 }, (_, idx) => ({
        eventUid: `h323-${idx}`,
        observedAt: new Date(baseMs + 500 + idx * 100).toISOString(),
        srcIp: '10.33.24.11',
        dstIp: '198.51.100.30',
        srcPort: 1720,
        dstPort: 55100,
        transport: 'TCP',
        dissectorProtocol: 'H.323',
        packetLength: 310,
      })),
      {
        eventUid: 'mgcp-0',
        observedAt: new Date(baseMs + 800).toISOString(),
        srcIp: '10.33.24.12',
        dstIp: '198.51.100.40',
        srcPort: 2427,
        dstPort: 2727,
        transport: 'UDP',
        dissectorProtocol: 'MGCP',
        packetLength: 210,
      },
    ];

    const ingest = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({ events }),
    });
    assert.equal(ingest.status, 200);
    assert.equal(ingest.json.accepted, 7);

    const protoRes = await apiJson(srv.baseUrl, '/api/protocols', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(protoRes.status, 200);
    assert.equal(protoRes.json.commsSummary.voipSignalingPackets, 7);

    const summaryMap = new Map<string, any>(
      (protoRes.json.summary || []).map((row: any) => [row.protocol, row])
    );
    assert.equal(summaryMap.get('SIP')?.totalObservations, 4);
    assert.equal(summaryMap.get('SIP')?.protocolRole, 'voip_signaling');
    assert.equal(summaryMap.get('H.323')?.totalObservations, 2);
    assert.equal(summaryMap.get('H.323')?.protocolRole, 'voip_signaling');
    assert.equal(summaryMap.get('MGCP')?.totalObservations, 1);
    assert.equal(summaryMap.get('MGCP')?.protocolRole, 'voip_signaling');
  } finally {
    await srv.close();
  }
});

test('PacketScope API: DNS-to-Flow attribution and RTP sequence/codec telemetry enrich VoIP & messaging visibility', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'dns-flow@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'DNS Flow Analyst',
        organizationName: 'DNS Attribution Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;

    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'Attribution-Sensor-01' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;

    const baseMs = Date.now() - 8000;
    const events = [
      // 1. Observed DNS response resolving whatsapp.net -> 157.240.22.53
      {
        eventUid: 'dns-wa-1',
        observedAt: new Date(baseMs).toISOString(),
        srcIp: '1.1.1.1',
        dstIp: '10.33.24.50',
        srcPort: 53,
        dstPort: 54321,
        transport: 'UDP',
        dissectorProtocol: 'DNS',
        dnsQuery: 'g.whatsapp.net',
        dnsAnswers: ['157.240.22.53'],
        packetLength: 148,
      },
      // 2. Subsequent SNI-less UDP media packet to 157.240.22.53 -> attributed to WhatsApp via DNS-to-Flow cache!
      {
        eventUid: 'udp-wa-1',
        observedAt: new Date(baseMs + 50).toISOString(),
        srcIp: '10.33.24.50',
        dstIp: '157.240.22.53',
        srcPort: 51111,
        dstPort: 3478,
        transport: 'UDP',
        dissectorProtocol: 'UDP',
        packetLength: 210,
      },
      // 3. RTP stream packets with true sequence numbers (gap 101 -> 104 = 2 lost packets) and Opus payload type 111
      ...[0, 1, 4, 5].map((seqOffset, idx) => ({
        eventUid: `rtp-seq-${idx}`,
        observedAt: new Date(baseMs + 200 + idx * 20).toISOString(),
        srcIp: '10.33.24.50',
        dstIp: '157.240.22.53',
        srcPort: 16400,
        dstPort: 16402,
        transport: 'UDP',
        dissectorProtocol: 'RTP',
        rtpDetected: true,
        rtpSeq: 100 + seqOffset,
        rtpSsrc: '0xdeadbeef',
        rtpPayloadType: 111,
        packetLength: 192,
      })),
    ];

    const ing = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({ events }),
    });
    assert.equal(ing.status, 200);
    assert.equal(ing.json.accepted, 6);

    const appsRes = await apiJson(srv.baseUrl, '/api/applications', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(appsRes.status, 200);
    const whatsappRow = (appsRes.json.summary || []).find((r: any) => r.appName === 'WhatsApp');
    assert.ok(whatsappRow, 'Expected SNI-less WhatsApp media flow to be attributed via DNS-to-Flow cache');
    assert.ok(whatsappRow.packetCount >= 2);

    const protoRes = await apiJson(srv.baseUrl, '/api/protocols', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(protoRes.status, 200);
    const stream = protoRes.json.rtpJitter?.streams?.[0];
    assert.ok(stream);
    assert.equal(stream.lossMethod, 'sequence');
    assert.equal(stream.estimatedLostPackets, 2);
    assert.equal(stream.codecLabel, 'Opus / WebRTC');
    assert.equal(stream.ssrc, '0xdeadbeef');
  } finally {
    await srv.close();
  }
});

test('Step 2 API: Traffic Cadence Fingerprinting (/api/applications) and Unified VoIP CDR (/api/protocols)', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'step2-api@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'Step2 Analyst',
        organizationName: 'Step2 Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;
    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'Step2-Sensor' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;
    const baseMs = Date.now() - 30_000;

    const events: any[] = [
      // Voice call cadence (steady 20ms, 180B SRTP)
      ...[0, 1, 2, 3, 4, 5].map((idx) => ({
        eventUid: `s2-voice-${idx}`,
        observedAt: new Date(baseMs + idx * 20).toISOString(),
        srcIp: idx % 2 === 0 ? '10.50.0.10' : '157.240.22.60',
        dstIp: idx % 2 === 0 ? '157.240.22.60' : '10.50.0.10',
        srcPort: idx % 2 === 0 ? 50000 : 3478,
        dstPort: idx % 2 === 0 ? 3478 : 50000,
        transport: 'UDP',
        dissectorProtocol: 'SRTP',
        rtpDetected: true,
        rtpPayloadType: 111,
        packetLength: 184,
        tlsSni: 'whatsapp.com',
      })),
      // Video call cadence (bursty 1100B UDP)
      ...[0, 1, 2, 3, 4, 5].map((idx) => ({
        eventUid: `s2-video-${idx}`,
        observedAt: new Date(baseMs + 500 + idx * 25).toISOString(),
        srcIp: idx % 2 === 0 ? '10.50.0.11' : '170.114.52.10',
        dstIp: idx % 2 === 0 ? '170.114.52.10' : '10.50.0.11',
        srcPort: idx % 2 === 0 ? 51000 : 8801,
        dstPort: idx % 2 === 0 ? 8801 : 51000,
        transport: 'UDP',
        dissectorProtocol: 'UDP',
        packetLength: 1120,
        tlsSni: 'zoom.us',
      })),
      // Text chat cadence (interactive ~350ms TCP TLS gaps)
      ...[0, 320, 760, 1300, 2100].map((off, idx) => ({
        eventUid: `s2-chat-${idx}`,
        observedAt: new Date(baseMs + 1000 + off).toISOString(),
        srcIp: idx % 2 === 0 ? '10.50.0.12' : '149.154.167.92',
        dstIp: idx % 2 === 0 ? '149.154.167.92' : '10.50.0.12',
        srcPort: idx % 2 === 0 ? 52000 : 443,
        dstPort: idx % 2 === 0 ? 443 : 52000,
        transport: 'TCP',
        dissectorProtocol: 'TLS',
        packetLength: 196,
        tlsSni: 'web.telegram.org',
      })),
      // Unified VoIP Call session: SIP INVITE -> STUN -> SIP 200 OK -> bidirectional RTP -> SIP BYE
      {
        eventUid: 's2-cdr-invite',
        observedAt: new Date(baseMs + 5000).toISOString(),
        srcIp: '10.50.0.25',
        dstIp: '198.51.100.88',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipMethod: 'INVITE',
        sdpMedia: 'audio',
        sipCallIdHash: 'cdr_hash_api_01',
        packetLength: 560,
      },
      {
        eventUid: 's2-cdr-stun',
        observedAt: new Date(baseMs + 5045).toISOString(),
        srcIp: '10.50.0.25',
        dstIp: '198.51.100.88',
        srcPort: 54000,
        dstPort: 3478,
        transport: 'UDP',
        dissectorProtocol: 'STUN',
        stunType: '0x0001',
        packetLength: 92,
      },
      {
        eventUid: 's2-cdr-200',
        observedAt: new Date(baseMs + 5175).toISOString(),
        srcIp: '198.51.100.88',
        dstIp: '10.50.0.25',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipStatusCode: '200',
        sipCallIdHash: 'cdr_hash_api_01',
        packetLength: 470,
      },
      ...[0, 1, 2, 3].map((idx) => ({
        eventUid: `s2-cdr-rtp-${idx}`,
        observedAt: new Date(baseMs + 5200 + idx * 20).toISOString(),
        srcIp: idx % 2 === 0 ? '10.50.0.25' : '198.51.100.88',
        dstIp: idx % 2 === 0 ? '198.51.100.88' : '10.50.0.25',
        srcPort: 16384,
        dstPort: 16384,
        transport: 'UDP',
        dissectorProtocol: 'RTP',
        rtpDetected: true,
        rtpSeq: 800 + Math.floor(idx / 2),
        rtpSsrc: idx % 2 === 0 ? '0xabcdef01' : '0x12345678',
        rtpPayloadType: 111,
        sipCallIdHash: 'cdr_hash_api_01',
        packetLength: 204,
      })),
      {
        eventUid: 's2-cdr-bye',
        observedAt: new Date(baseMs + 7200).toISOString(),
        srcIp: '10.50.0.25',
        dstIp: '198.51.100.88',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipMethod: 'BYE',
        sipCallIdHash: 'cdr_hash_api_01',
        packetLength: 310,
      },
    ];

    const ing = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({ events }),
    });
    assert.equal(ing.status, 200);
    assert.equal(ing.json.accepted, events.length);

    const appsRes = await apiJson(srv.baseUrl, '/api/applications', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(appsRes.status, 200);
    const fp = appsRes.json.cadenceFingerprints;
    assert.ok(fp, 'Expected cadenceFingerprints in /api/applications');
    assert.ok(fp.voiceCallFlows >= 1);
    assert.ok(fp.videoCallFlows >= 1);
    assert.ok(fp.textChatFlows >= 1);

    const protoRes = await apiJson(srv.baseUrl, '/api/protocols', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(protoRes.status, 200);
    const cdr = protoRes.json.callDetailRecords;
    assert.ok(cdr, 'Expected callDetailRecords in /api/protocols');
    const rec = cdr.records.find((r: any) => r.sipCallIdHash === 'cdr_hash_api_01');
    assert.ok(rec, 'Expected correlated CDR record for cdr_hash_api_01');
    assert.equal(rec.natPath, 'STUN ICE');
    assert.equal(rec.setupDelayMs, 175);
    assert.equal(rec.codecLabel, 'Opus / WebRTC');
    assert.equal(rec.disposition, 'completed');
    assert.ok(rec.mosScore !== null && rec.mosScore >= 4.0);
  } finally {
    await srv.close();
  }
});

test('Step 3 API: VoIP security policy alerts trigger on SIP floods / one-way media and Linux SPAN agent downloads cleanly', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'step3-api@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'Step3 SecOps',
        organizationName: 'Step3 Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;

    // 1. Download Linux / SPAN agent script
    const dlRes = await fetch(`${srv.baseUrl}/api/agent/download/linux-script`);
    assert.equal(dlRes.status, 200);
    const scriptBody = await dlRes.text();
    assert.ok(scriptBody.includes('PacketScope-Linux-Agent.sh') || scriptBody.includes('sip.Call-ID'));

    // 2. Register sensor and create VoIP security rules
    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'SPAN-Gateway-Linux' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;

    for (const rule of [
      { name: 'SIP Failure Flood', ruleType: 'sip_failure_spike', threshold: 3, windowMinutes: 5, severity: 'critical' },
      { name: 'SIP Register Burst', ruleType: 'sip_registration_burst', threshold: 4, windowMinutes: 5, severity: 'warning' },
      { name: 'One-Way Audio Guard', ruleType: 'voip_one_way_media', threshold: 1, windowMinutes: 10, severity: 'warning' },
    ]) {
      const rRes = await apiJson(srv.baseUrl, '/api/alert-rules', {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
        body: JSON.stringify(rule),
      });
      assert.equal(rRes.status, 201);
    }

    // 3. Ingest SIP failure spike + REGISTER burst + one-way RTP call
    const baseMs = Date.now() - 10_000;
    const events: any[] = [
      ...[0, 1, 2].map((i) => ({
        eventUid: `s3-fail-${i}`,
        observedAt: new Date(baseMs + i * 200).toISOString(),
        srcIp: '203.0.113.55',
        dstIp: '10.60.0.10',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipStatusCode: '403',
        packetLength: 390,
      })),
      ...[0, 1, 2, 3].map((i) => ({
        eventUid: `s3-reg-${i}`,
        observedAt: new Date(baseMs + 1000 + i * 100).toISOString(),
        srcIp: '198.51.100.200',
        dstIp: '10.60.0.10',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipMethod: 'REGISTER',
        packetLength: 440,
      })),
      {
        eventUid: 's3-ow-inv',
        observedAt: new Date(baseMs + 2000).toISOString(),
        srcIp: '10.60.0.50',
        dstIp: '198.51.100.99',
        srcPort: 5060,
        dstPort: 5060,
        transport: 'UDP',
        dissectorProtocol: 'SIP',
        sipMethod: 'INVITE',
        sipCallIdHash: 's3_oneway_hash',
        packetLength: 520,
      },
      ...[0, 1, 2, 3].map((i) => ({
        eventUid: `s3-ow-rtp-${i}`,
        observedAt: new Date(baseMs + 2100 + i * 20).toISOString(),
        srcIp: '10.60.0.50',
        dstIp: '198.51.100.99',
        srcPort: 16384,
        dstPort: 16384,
        transport: 'UDP',
        dissectorProtocol: 'RTP',
        rtpDetected: true,
        rtpSeq: 100 + i,
        sipCallIdHash: 's3_oneway_hash',
        packetLength: 200,
      })),
    ];

    const ing = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({ events }),
    });
    assert.equal(ing.status, 200);
    assert.ok(ing.json.alertsTriggered >= 3, `Expected >= 3 alertsTriggered, got ${ing.json.alertsTriggered}`);

    const alertsRes = await apiJson(srv.baseUrl, '/api/alerts', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(alertsRes.status, 200);
    const titles = (alertsRes.json.items || []).map((a: any) => a.title as string);
    assert.ok(titles.some((t: string) => t.includes('SIP failure')));
    assert.ok(titles.some((t: string) => t.includes('SIP registration burst')));
    assert.ok(titles.some((t: string) => t.includes('one-way media')));
  } finally {
    await srv.close();
  }
});

test('Geospatial MOS Heatmap API: /api/protocols overlays stream MOS onto geolocated origin and destination VoIP IPs', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'geomos-api@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'GeoMOS Tester',
        organizationName: 'GeoMOS Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;

    // Seed cached GeoIP intelligence for two public VoIP endpoints (Frankfurt healthy, Singapore degraded)
    const { getDb } = await import('./db/sqlite.ts');
    const db = getDb();
    const nowIso = new Date().toISOString();
    const insertGeo = db.prepare(
      `INSERT INTO ip_intelligence (ip, ip_version, is_public, asn, isp, org_name, country_code, country_name, city, latitude, longitude, provider_source, last_refreshed_at)
       VALUES (?, 4, 1, ?, ?, ?, ?, ?, ?, ?, ?, 'ipwho.is', ?)`
    );
    insertGeo.run('185.20.10.5', 'AS3320', 'Deutsche Telekom', 'DE SBC', 'DE', 'Germany', 'Frankfurt', 50.1109, 8.6821, nowIso);
    insertGeo.run('103.21.244.10', 'AS13335', 'Cloudflare APAC', 'SG Media', 'SG', 'Singapore', 'Singapore', 1.3521, 103.8198, nowIso);

    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'GeoMOS-Edge-Sensor' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;

    const baseMs = Date.now() - 20_000;
    const events: any[] = [
      // Healthy stream to Frankfurt (steady 20ms pacing, sequential seq)
      ...[0, 1, 2, 3, 4].map((i) => ({
        eventUid: `geo-de-${i}`,
        observedAt: new Date(baseMs + i * 20).toISOString(),
        srcIp: '10.10.0.15',
        dstIp: '185.20.10.5',
        srcPort: 16384,
        dstPort: 18000,
        transport: 'UDP',
        dissectorProtocol: 'RTP',
        rtpDetected: true,
        rtpSeq: 100 + i,
        packetLength: 200,
      })),
      // Degraded stream from Singapore (erratic jitter + skipped seq packets)
      ...[0, 1, 2, 3].map((i) => ({
        eventUid: `geo-sg-${i}`,
        observedAt: new Date(baseMs + 5000 + i * (i % 2 === 0 ? 15 : 145)).toISOString(),
        srcIp: '103.21.244.10',
        dstIp: '10.10.0.22',
        srcPort: 20000,
        dstPort: 20002,
        transport: 'UDP',
        dissectorProtocol: 'SRTP',
        rtpDetected: true,
        rtpSeq: 500 + i * 4,
        packetLength: 200,
      })),
    ];

    const ing = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({ events }),
    });
    assert.equal(ing.status, 200);

    const protoRes = await apiJson(srv.baseUrl, '/api/protocols', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(protoRes.status, 200);
    assert.ok(protoRes.json.geoMosHeatmap);
    assert.equal(protoRes.json.geoMosHeatmap.geolocatedEndpoints, 2);
    assert.equal(protoRes.json.geoMosHeatmap.nodes.length, 2);
    assert.equal(protoRes.json.geoMosHeatmap.worstRegion.countryName, 'Singapore');
    assert.ok(protoRes.json.geoMosHeatmap.worstRegion.avgMosScore < 3.6);
    assert.equal(protoRes.json.geoMosHeatmapScopes.origin.geolocatedEndpoints, 1);
    assert.equal(protoRes.json.geoMosHeatmapScopes.destination.geolocatedEndpoints, 1);
  } finally {
    await srv.close();
  }
});

test('Protocol Filter API: /api/protocols returns transport breakdowns and port 443 metadata for TCP/UDP/HTTPS/DNS filtering', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'protofilter-api@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'ProtoFilter Ops',
        organizationName: 'ProtoFilter Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;

    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'ProtoFilter-Sensor' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;

    const baseMs = Date.now() - 10_000;
    const ing = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({
        events: [
          {
            eventUid: 'pf-dns-udp',
            observedAt: new Date(baseMs).toISOString(),
            srcIp: '10.0.1.10',
            dstIp: '8.8.8.8',
            srcPort: 51200,
            dstPort: 53,
            transport: 'UDP',
            dissectorProtocol: 'DNS',
            dnsQuery: 'meet.jit.si',
            packetLength: 74,
          },
          {
            eventUid: 'pf-dns-tcp',
            observedAt: new Date(baseMs + 50).toISOString(),
            srcIp: '10.0.1.10',
            dstIp: '1.1.1.1',
            srcPort: 51201,
            dstPort: 53,
            transport: 'TCP',
            dissectorProtocol: 'DNS',
            dnsQuery: 'zoom.us',
            packetLength: 92,
          },
          {
            eventUid: 'pf-tls-443',
            observedAt: new Date(baseMs + 100).toISOString(),
            srcIp: '10.0.1.10',
            dstIp: '93.184.216.34',
            srcPort: 54000,
            dstPort: 443,
            transport: 'TCP',
            dissectorProtocol: 'TLS',
            tlsSni: 'app.packetscope.example',
            packetLength: 517,
          },
        ],
      }),
    });
    assert.equal(ing.status, 200);

    const protoRes = await apiJson(srv.baseUrl, '/api/protocols', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(protoRes.status, 200);

    const dnsRow = protoRes.json.summary.find((s: any) => s.protocol === 'DNS');
    assert.ok(dnsRow);
    assert.equal(dnsRow.totalObservations, 2);
    assert.equal(dnsRow.totalBytes, 166);
    assert.equal(dnsRow.transportCounts.UDP.totalObservations, 1);
    assert.equal(dnsRow.transportCounts.UDP.totalBytes, 74);
    assert.equal(dnsRow.transportCounts.TCP.totalObservations, 1);
    assert.equal(dnsRow.transportCounts.TCP.totalBytes, 92);
    assert.ok(dnsRow.transports.includes('UDP') && dnsRow.transports.includes('TCP'));

    const tlsRow = protoRes.json.summary.find((s: any) => s.protocol === 'TLS');
    assert.ok(tlsRow);
    assert.equal(tlsRow.port443Count, 1);
    assert.equal(tlsRow.totalBytes, 517);
    assert.equal(tlsRow.transportCounts.TCP.totalBytes, 517);
    assert.deepEqual(tlsRow.transports, ['TCP']);
  } finally {
    await srv.close();
  }
});

test('Overview 60m volume series, scoped 25-row CSV export, and GeoIP region metadata work end-to-end', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'overview60m-api@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'Overview Tester',
        organizationName: 'Overview60m Org',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;

    const { getDb } = await import('./db/sqlite.ts');
    const db = getDb();
    db.prepare(
      `INSERT OR REPLACE INTO ip_intelligence (ip, ip_version, is_public, asn, isp, org_name, country_code, country_name, region, city, latitude, longitude, provider_source, last_refreshed_at)
       VALUES (?, 4, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ipwho.is', ?)`
    ).run('9.9.9.9', 'AS19281', 'Quad9', 'Quad9 Public DNS', 'US', 'United States', 'California', 'Berkeley', 37.8715, -122.273, new Date().toISOString());

    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
      body: JSON.stringify({ name: 'Overview60m-Sensor' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorToken = sensorRes.json.rawToken;

    const nowMs = Date.now();
    const events = Array.from({ length: 30 }, (_, idx) => ({
      eventUid: `ov60-${idx}`,
      observedAt: new Date(nowMs - idx * 500).toISOString(),
      srcIp: '10.1.0.10',
      dstIp: '9.9.9.9',
      srcPort: 50000 + idx,
      dstPort: 53,
      transport: 'UDP',
      dissectorProtocol: 'DNS',
      dnsQuery: 'api.packetscope.example',
      packetLength: 100 + idx,
    }));

    const ing = await apiJson(srv.baseUrl, '/api/agent/ingest', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({ events }),
    });
    assert.equal(ing.status, 200);
    assert.equal(ing.json.accepted, 30);

    const ovRes = await apiJson(srv.baseUrl, '/api/dashboard/overview', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(ovRes.status, 200);
    assert.equal(ovRes.json.volumeLast60m.length, 60);
    const total60mPackets = ovRes.json.volumeLast60m.reduce((s: number, p: any) => s + p.packets, 0);
    assert.equal(total60mPackets, 30);

    const csvRes = await fetch(`${srv.baseUrl}/api/traffic/export.csv?page=1&pageSize=25`, {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(csvRes.status, 200);
    const csvLines = (await csvRes.text()).trim().split('\n');
    assert.equal(csvLines.length, 26); // 1 header + 25 rows

    const geoRes = await apiJson(srv.baseUrl, '/api/geography', {
      headers: { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId },
    });
    assert.equal(geoRes.status, 200);
    const quadMarker = geoRes.json.markers.find((m: any) => m.ip === '9.9.9.9');
    assert.ok(quadMarker);
    assert.equal(quadMarker.region, 'California');
    assert.equal(quadMarker.city, 'Berkeley');
    assert.equal(quadMarker.countryName, 'United States');
    assert.equal(quadMarker.latitude, 37.8715);
  } finally {
    await srv.close();
  }
});

test('PacketScope API: external alert channels SSRF protection, automated retention prune, header capture import, TLS fingerprints, topology, drilldown, anomalies, and sensor BPF profiles', async () => {
  const srv = await startTestServer();
  try {
    const reg = await apiJson(srv.baseUrl, '/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'secops@packetscope.test',
        password: 'StrongPassword123!',
        displayName: 'SecOps Admin',
        organizationName: 'SecOps Enterprise',
      }),
    });
    assert.equal(reg.status, 201);
    const token = reg.json.token;
    const orgId = reg.json.organizations[0].id;
    const headers = { Authorization: `Bearer ${token}`, 'X-Organization-Id': orgId };

    // Seed Quad9 external IP intel cleanly
    const { getDb } = await import('./db/sqlite.ts');
    const db = getDb();
    db.prepare(
      `INSERT OR REPLACE INTO ip_intelligence (ip, ip_version, is_public, asn, isp, org_name, country_code, country_name, region, city, latitude, longitude, provider_source, last_refreshed_at)
       VALUES (?, 4, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ipwho.is', ?)`
    ).run('9.9.9.9', 'AS19281', 'Quad9', 'Quad9 Public DNS', 'US', 'United States', 'California', 'Berkeley', 37.8715, -122.273, new Date().toISOString());

    // 1. Register sensor + send check-in telemetry + update BPF profile + download .bpf config
    const sensorRes = await apiJson(srv.baseUrl, '/api/sensors', {
      method: 'POST',
      headers,
      body: JSON.stringify({ name: 'Edge-Probe-01' }),
    });
    assert.equal(sensorRes.status, 201);
    const sensorId = sensorRes.json.sensor.id;
    const sensorToken = sensorRes.json.rawToken;

    const checkin = await apiJson(srv.baseUrl, '/api/agent/check-in', {
      method: 'POST',
      headers: { Authorization: `Bearer ${sensorToken}` },
      body: JSON.stringify({
        hostname: 'probe-01.lan',
        activeInterface: 'eth0',
        captureRunning: true,
        interfaceAvailable: true,
        cpuPct: 38.5,
        memMb: 412,
        ringBufferPct: 84,
        packetsDropped: 25,
        agentTimestamp: new Date(Date.now() - 4000).toISOString(),
      }),
    });
    assert.equal(checkin.status, 200);
    assert.equal(checkin.json.bpfPresetName, 'all-metadata');
    assert.ok(Math.abs(checkin.json.clockOffsetMs) >= 2000);

    const bpfReject = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ bpfFilter: 'port 53; cat /etc/passwd' }),
    });
    assert.equal(bpfReject.status, 400);

    const bpfUpdate = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ bpfPresetName: 'voip-sip-rtp' }),
    });
    assert.equal(bpfUpdate.status, 200);
    assert.equal(bpfUpdate.json.bpfPresetName, 'voip-sip-rtp');

    const bpfDownload = await fetch(`${srv.baseUrl}/api/sensors/${sensorId}/bpf-config`, { headers });
    assert.equal(bpfDownload.status, 200);
    const bpfText = await bpfDownload.text();
    assert.ok(bpfText.includes('Preset: voip-sip-rtp'));
    assert.ok(bpfText.includes('udp portrange 10000-20000'));

    // 2. External alert channels: reject SSRF localhost/private IP, accept Slack with secret masking
    const ssrfRes = await apiJson(srv.baseUrl, '/api/alert-channels', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Bad SSRF Hook',
        channelType: 'webhook',
        endpointUrl: 'http://127.0.0.1:8080/internal-hook',
        minSeverity: 'warning',
        cooldownMinutes: 15,
      }),
    });
    assert.equal(ssrfRes.status, 400);

    const slackRes = await apiJson(srv.baseUrl, '/api/alert-channels', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'SecOps Slack',
        channelType: 'slack',
        endpointUrl: 'https://hooks.slack.com/services/T000/B000/XXXX',
        signingSecret: 'super-hmac-secret',
        minSeverity: 'warning',
        cooldownMinutes: 15,
      }),
    });
    assert.equal(slackRes.status, 201);
    const channelId = slackRes.json.id;
    assert.equal(slackRes.json.hasSigningSecret, true);

    const listCh = await apiJson(srv.baseUrl, '/api/alert-channels', { headers });
    assert.equal(listCh.status, 200);
    assert.equal(listCh.json.items.length, 1);
    assert.equal(listCh.json.items[0].hasSigningSecret, true);
    assert.equal((listCh.json.items[0] as any).signingSecret, undefined);

    const toggleCh = await apiJson(srv.baseUrl, `/api/alert-channels/${channelId}`, {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(toggleCh.status, 200);

    // 3. Create anomaly rules (port_scan_sweep + dns_high_entropy)
    const ruleScan = await apiJson(srv.baseUrl, '/api/alert-rules', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'Port Scan Rule',
        ruleType: 'port_scan_sweep',
        threshold: 10,
        windowMinutes: 60,
        severity: 'critical',
      }),
    });
    assert.equal(ruleScan.status, 201);

    const ruleDns = await apiJson(srv.baseUrl, '/api/alert-rules', {
      method: 'POST',
      headers,
      body: JSON.stringify({
        name: 'High Entropy DNS Rule',
        ruleType: 'dns_high_entropy',
        threshold: 3,
        windowMinutes: 60,
        severity: 'warning',
      }),
    });
    assert.equal(ruleDns.status, 201);

    // 4. Header-only Suricata eve.json import with TLS JA3/ALPN, high-entropy DNS, and port scan sweep
    const nowIso = new Date().toISOString();
    const eveRecords = [
      {
        timestamp: nowIso,
        event_type: 'tls',
        src_ip: '10.88.0.15',
        src_port: 54001,
        dest_ip: '9.9.9.9',
        dest_port: 443,
        proto: 'TCP',
        tls: {
          sni: '',
          version: 'TLS 1.3',
          alpn: ['h2'],
          ja3: { hash: 'cd08e31494f9531f560d64c695473da9' },
        },
      },
      {
        timestamp: nowIso,
        event_type: 'dns',
        src_ip: '10.88.0.15',
        src_port: 54002,
        dest_ip: '9.9.9.9',
        dest_port: 53,
        proto: 'UDP',
        dns: { rrname: 'k8s9v2m7q4p1x6z3b5n0r8c2d7f9e1a4.tunnel.example.net' },
      },
      ...Array.from({ length: 12 }, (_, idx) => ({
        timestamp: nowIso,
        event_type: 'flow',
        src_ip: '10.88.0.99',
        src_port: 41000 + idx,
        dest_ip: '10.88.0.10',
        dest_port: 100 + idx,
        proto: 'TCP',
      })),
    ];
    const importRes = await apiJson(srv.baseUrl, `/api/sensors/${sensorId}/import-file`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        fileName: 'eve-sample.json',
        format: 'suricata',
        contentBase64: Buffer.from(eveRecords.map((r) => JSON.stringify(r)).join('\n'), 'utf8').toString('base64'),
      }),
    });
    assert.equal(importRes.status, 200);
    assert.equal(importRes.json.formatDetected, 'suricata_eve');
    assert.equal(importRes.json.accepted, 14);
    assert.ok(importRes.json.alertsTriggered >= 1);

    // 5. Verify TLS fingerprint summary in /api/applications
    const appsRes = await apiJson(srv.baseUrl, '/api/applications', { headers });
    assert.equal(appsRes.status, 200);
    assert.ok(appsRes.json.tlsFingerprintSummary);
    assert.equal(appsRes.json.tlsFingerprintSummary.fingerprintedPackets, 1);
    assert.equal(appsRes.json.tlsFingerprintSummary.fingerprints[0].ja3, 'cd08e31494f9531f560d64c695473da9');
    assert.equal(appsRes.json.tlsFingerprintSummary.fingerprints[0].clientFamily, 'Chromium / BoringSSL Stack');

    // 6. Verify Topology Graph & Endpoint Investigation Drawer endpoint
    const topoRes = await apiJson(srv.baseUrl, '/api/topology', { headers });
    assert.equal(topoRes.status, 200);
    assert.ok(topoRes.json.internalHostsCount >= 2);
    assert.equal(topoRes.json.externalEndpointsCount, 1);
    assert.ok(topoRes.json.edges.some((e: any) => e.source === '10.88.0.15' && e.target === '9.9.9.9'));

    const invRes = await apiJson(srv.baseUrl, '/api/investigate/endpoint?ip=10.88.0.15', { headers });
    assert.equal(invRes.status, 200);
    assert.equal(invRes.json.ip, '10.88.0.15');
    assert.equal(invRes.json.totals.packets, 2);
    assert.equal(invRes.json.peers[0].ip, '9.9.9.9');
    assert.equal(invRes.json.tlsFingerprints[0].ja3, 'cd08e31494f9531f560d64c695473da9');

    // 7. Verify Metadata Anomaly Analytics
    const anomRes = await apiJson(srv.baseUrl, '/api/analytics/anomalies?windowMinutes=120', { headers });
    assert.equal(anomRes.status, 200);
    assert.equal(anomRes.json.portScans.length, 1);
    assert.equal(anomRes.json.highEntropyDns.length, 1);

    // 8. Automated retention pruning: insert a 60-day old packet, run prune with 7-day policy
    await apiJson(srv.baseUrl, '/api/settings', {
      method: 'PATCH',
      headers,
      body: JSON.stringify({ packetEventsDays: 7 }),
    });
    const oldIso = new Date(Date.now() - 60 * 24 * 60 * 60 * 1000).toISOString();
    db.prepare(
      `INSERT INTO packet_events (id, event_uid, organization_id, sensor_id, observed_at, src_ip, dst_ip, transport, protocol, app_label, packet_length, confidence, detection_method, classification_mode, traffic_direction, created_at)
       VALUES (?, ?, ?, ?, ?, '10.88.0.15', '9.9.9.9', 'UDP', 'DNS', 'DNS', 80, 'HIGH', 'test', 'dissector', 'outbound', ?)`
    ).run('pkt_old_retention_1', 'uid_old_ret_1', orgId, sensorId, oldIso, oldIso);

    const pruneRes = await apiJson(srv.baseUrl, '/api/settings/retention/run', {
      method: 'POST',
      headers,
    });
    assert.equal(pruneRes.status, 200);
    assert.equal(pruneRes.json.deletedPackets, 1);

    // Clean up test alert channel
    const delCh = await apiJson(srv.baseUrl, `/api/alert-channels/${channelId}`, {
      method: 'DELETE',
      headers,
    });
    assert.equal(delCh.status, 200);
  } finally {
    await srv.close();
  }
});


