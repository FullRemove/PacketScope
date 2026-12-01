export type NavSection =
  | 'overview'
  | 'live-traffic'
  | 'applications'
  | 'protocols'
  | 'stun-turn'
  | 'geography'
  | 'ip-intelligence'
  | 'sensors'
  | 'inventory'
  | 'alerts'
  | 'analytics'
  | 'reports'
  | 'settings'
  | 'administration';

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  role: 'owner' | 'admin' | 'analyst' | 'viewer';
}

export interface AuthUser {
  id: string;
  email: string;
  displayName: string;
}

export interface OverviewResponse {
  kpis: {
    packets24h: number;
    packetsPerSecond: number;
    activeSensors: number;
    registeredSensors: number;
    uniqueSrcIps: number;
    uniqueDstIps: number;
    detectedApplications: number;
    confirmedStunPackets: number;
    confirmedTurnPackets: number;
    suspectedWebrtcFlows: number;
    unclassifiedPackets: number;
    lastPacketAt: string | null;
  };
  voipAndChat?: {
    voipVideoPackets: number;
    messagingChatPackets: number;
    sipAndMediaPackets: number;
    activeVoipApps: number;
    activeMessagingApps: number;
    topPlatforms: Array<{
      name: string;
      category: 'voip_video' | 'messaging_chat';
      packets: number;
    }>;
  };
  protocolDistribution: Array<{ name: string; count: number; bytes: number }>;
  appDistribution: Array<{ name: string; count: number; highConfidence: number }>;
  volumeTimeline: Array<{ bucket: string; packets: number; bytes: number }>;
  volumeLast60m?: MinuteVolumePoint[];
  topSrcIps: Array<{ ip: string; packets: number; bytes: number }>;
  topDstIps: Array<{ ip: string; packets: number; bytes: number }>;
  recentFeed: TrafficEventItem[];
  sensors: Array<{
    id: string;
    name: string;
    status: string;
    activeInterface: string | null;
    captureRunning: number;
    packetsObserved: number;
    lastHeartbeatAt: string | null;
    lastError: string | null;
  }>;
  openAlerts: Array<{
    id: string;
    severity: string;
    title: string;
    description: string;
    status: string;
    triggeredAt: string;
  }>;
  updatedAt: string;
}

export interface MinuteVolumePoint {
  bucket: string;
  label: string;
  packets: number;
  bytes: number;
}

export interface TrafficEventItem {
  id: string;
  observedAt: string;
  sensorId: string;
  sensorName: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  transport: string;
  protocol: string;
  appLabel: string;
  hostname: string | null;
  packetLength: number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW' | 'UNCLASSIFIED';
  detectionMethod?: string;
  classificationMode?: 'confirmed' | 'inferred';
  trafficDirection?: string;
  tlsAlpn?: string | null;
  tlsJa3?: string | null;
  tlsJa4?: string | null;
  tlsCipherSuite?: string | null;
  tlsVersion?: string | null;
}

export interface SensorRecord {
  id: string;
  organizationId: string;
  networkId: string | null;
  networkName: string | null;
  name: string;
  hostname: string | null;
  osVersion: string | null;
  agentVersion: string | null;
  tokenPrefix: string;
  status: 'online' | 'offline' | 'warning' | 'error' | 'paused';
  captureRunning: number;
  interfaceAvailable: number;
  activeInterface: string | null;
  packetsObserved: number;
  recordsParsed: number;
  recordsQueued: number;
  recordsSubmitted: number;
  recordsAccepted: number;
  recordsRejected: number;
  lastHeartbeatAt: string | null;
  lastPacketAt: string | null;
  lastError: string | null;
  revokedAt: string | null;
  createdAt: string;
  cpuPct?: number | null;
  memMb?: number | null;
  ringBufferPct?: number | null;
  packetsDropped?: number;
  clockOffsetMs?: number | null;
  bpfFilter?: string | null;
  bpfPresetName?: string | null;
}

export interface StunTurnEventRecord {
  id: string;
  category: 'confirmed_stun' | 'confirmed_turn' | 'suspected_webrtc' | 'unclassified_udp';
  messageType: string;
  stunMethod: string | null;
  stunClass: string | null;
  attributesMeta: string | null;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  positivelyDecoded: number;
  confidence: string;
  evidence: string;
  observedAt: string;
  sensorId: string;
  sensorName: string;
}

export interface GeoMarkerItem {
  ip: string;
  activityCount: number;
  lastObservedAt: string;
  asn: string | null;
  isp: string | null;
  orgName: string | null;
  countryCode: string | null;
  countryName: string | null;
  region?: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  providerSource: string;
}

export type JitterStabilityStatus = 'stable' | 'elevated' | 'unstable';

export type MosQualityRating = 'excellent' | 'good' | 'fair' | 'poor' | 'bad';

export type VoipDegradationPattern =
  | 'healthy'
  | 'transient_hiccup'
  | 'chronic_degradation';

export interface VoipMosTrendPoint {
  index: number;
  startedAt: string;
  observedAt: string;
  mosScore: number;
  rFactor: number;
  rating: MosQualityRating;
  avgJitterMs: number;
  packetLossPct: number;
  sampleCount: number;
}

export interface RtpJitterPoint {
  index: number;
  observedAt: string;
  intervalMs: number;
  jitterMs: number;
  smoothedJitterMs: number;
}

export interface RtpStreamJitterReport {
  streamKey: string;
  sensorName: string;
  protocol: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  packetCount: number;
  avgJitterMs: number;
  maxJitterMs: number;
  latestJitterMs: number;
  instabilityCount: number;
  estimatedLostPackets: number;
  packetLossPct: number;
  nominalPacingMs: number | null;
  lossMethod: 'sequence' | 'cadence_gap';
  ssrc?: string | null;
  codecLabel?: string | null;
  mosScore: number;
  rFactor: number;
  mosRating: MosQualityRating;
  effectiveLatencyMs: number;
  mosPattern: VoipDegradationPattern;
  minMosScore: number;
  maxMosScore: number;
  degradedWindows: number;
  mosTimeline: VoipMosTrendPoint[];
  status: JitterStabilityStatus;
  firstSeenAt: string;
  lastSeenAt: string;
  points: RtpJitterPoint[];
}

export interface RtpJitterAnalysisSummary {
  totalStreams: number;
  stableStreams: number;
  elevatedStreams: number;
  unstableStreams: number;
  overallAvgJitterMs: number;
  overallPeakJitterMs: number;
  overallAvgLossPct: number;
  overallMosScore: number;
  overallMosRating: MosQualityRating | null;
  instabilityEvents: number;
  streams: RtpStreamJitterReport[];
}

export type LatencyCellSeverity = 'none' | 'nominal' | 'moderate' | 'elevated' | 'bottleneck';

export interface VoipLatencyHeatmapBucket {
  index: number;
  startAt: string;
  endAt: string;
  label: string;
  concurrentElevatedCount: number;
}

export interface VoipLatencyHeatmapCell {
  bucketIndex: number;
  sampleCount: number;
  avgIntervalMs: number;
  maxIntervalMs: number;
  severity: LatencyCellSeverity;
}

export interface VoipLatencyHeatmapRow {
  endpointKey: string;
  protocol: string;
  srcIp: string;
  dstIp: string;
  packetCount: number;
  avgIntervalMs: number;
  peakIntervalMs: number;
  cells: VoipLatencyHeatmapCell[];
}

export interface VoipLatencyHeatmapSummary {
  totalEndpoints: number;
  correlatedSpikes: number;
  peakDelayMs: number;
  bottleneckEndpoint: string | null;
  windowStartAt: string | null;
  windowEndAt: string | null;
  buckets: VoipLatencyHeatmapBucket[];
  rows: VoipLatencyHeatmapRow[];
}

export type AlertRuleType =
  | 'sensor_offline'
  | 'agent_failure'
  | 'ingestion_failure'
  | 'traffic_spike'
  | 'dns_burst'
  | 'connection_volume'
  | 'new_public_endpoint'
  | 'voip_mos_below'
  | 'sip_failure_spike'
  | 'sip_registration_burst'
  | 'voip_one_way_media'
  | 'port_scan_sweep'
  | 'c2_beaconing'
  | 'dns_high_entropy'
  | 'unusual_asn_shift';

export interface AlertRuleRecord {
  id: string;
  name: string;
  ruleType: AlertRuleType;
  threshold: number;
  windowMinutes: number;
  severity: 'info' | 'warning' | 'critical';
  enabled: boolean | number;
  createdAt: string;
}

export type TrafficBehaviorClass =
  | 'voice_call'
  | 'video_call'
  | 'text_chat'
  | 'nat_control'
  | 'general_signaling';

export interface FlowFingerprintItem {
  flowId: string;
  sensorName: string;
  endpointA: string;
  endpointB: string;
  transport: string;
  protocol: string;
  appLabel: string;
  behavior: TrafficBehaviorClass;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  packetCount: number;
  totalBytes: number;
  avgPacketBytes: number;
  maxPacketBytes: number;
  medianIntervalMs: number;
  intervalStdDevMs: number;
  bidirectionalRatio: number;
  durationMs: number;
  reason: string;
  lastSeenAt: string;
}

export interface TrafficFingerprintSummary {
  totalAnalyzedFlows: number;
  voiceCallFlows: number;
  videoCallFlows: number;
  textChatFlows: number;
  flows: FlowFingerprintItem[];
}

export type CdrMediaType = 'audio' | 'video' | 'signaling_only';
export type CdrNatPath = 'TURN Relay' | 'STUN ICE' | 'Direct / LAN';
export type CdrDisposition = 'completed' | 'active_or_ringing' | 'one_way_media' | 'failed';

export interface CallDetailRecord {
  callId: string;
  sensorName: string;
  initiatorIp: string;
  responderIp: string;
  signalingProtocol: string;
  mediaProtocol: string;
  appLabel: string;
  mediaType: CdrMediaType;
  natPath: CdrNatPath;
  startedAt: string;
  endedAt: string;
  durationSec: number;
  setupDelayMs: number | null;
  signalingPackets: number;
  mediaPackets: number;
  natPackets: number;
  totalBytes: number;
  codecLabel: string | null;
  mosScore: number | null;
  mosRating: MosQualityRating | null;
  packetLossPct: number | null;
  sipCallIdHash: string | null;
  disposition: CdrDisposition;
}

export interface CallDetailRecordsSummary {
  totalCalls: number;
  completedCalls: number;
  oneWayOrFailedCalls: number;
  avgDurationSec: number;
  avgSetupDelayMs: number | null;
  avgMosScore: number | null;
  records: CallDetailRecord[];
}

export type GeoMosHeatSeverity = 'healthy' | 'moderate' | 'degraded' | 'critical';
export type GeoMosRoleScope = 'all' | 'origin' | 'destination';

export interface VoipGeoMosEndpointDetail {
  ip: string;
  roles: Array<'origin' | 'destination'>;
  asn: string | null;
  isp: string | null;
  orgName: string | null;
  avgMosScore: number;
  minMosScore: number;
  mosRating: MosQualityRating;
  avgJitterMs: number;
  avgPacketLossPct: number;
  streamCount: number;
  degradedStreamCount: number;
  packetCount: number;
  topStreamKey: string;
}

export interface VoipGeoMosNode {
  key: string;
  latitude: number;
  longitude: number;
  countryCode: string | null;
  countryName: string | null;
  city: string | null;
  regionLabel: string;
  avgMosScore: number;
  minMosScore: number;
  mosRating: MosQualityRating;
  heatSeverity: GeoMosHeatSeverity;
  streamCount: number;
  degradedStreamCount: number;
  originStreams: number;
  destinationStreams: number;
  packetCount: number;
  avgJitterMs: number;
  avgPacketLossPct: number;
  endpoints: VoipGeoMosEndpointDetail[];
}

export interface VoipGeoMosArc {
  key: string;
  originKey: string;
  destKey: string;
  originLabel: string;
  destLabel: string;
  originLat: number;
  originLon: number;
  destLat: number;
  destLon: number;
  avgMosScore: number;
  mosRating: MosQualityRating;
  heatSeverity: GeoMosHeatSeverity;
  streamCount: number;
  packetCount: number;
}

export interface VoipGeoRegionSummary {
  countryKey: string;
  countryCode: string | null;
  countryName: string;
  avgMosScore: number;
  minMosScore: number;
  mosRating: MosQualityRating;
  heatSeverity: GeoMosHeatSeverity;
  streamCount: number;
  degradedStreamCount: number;
  endpointCount: number;
  packetCount: number;
  avgJitterMs: number;
  avgPacketLossPct: number;
  primaryNodeKey: string;
}

export interface VoipGeoMosHeatmapSummary {
  totalPublicEndpoints: number;
  geolocatedEndpoints: number;
  geolocatedStreams: number;
  globalAvgMos: number | null;
  degradedRegionsCount: number;
  worstRegion: {
    countryCode: string | null;
    countryName: string;
    avgMosScore: number;
    mosRating: MosQualityRating;
    primaryNodeKey: string;
  } | null;
  nodes: VoipGeoMosNode[];
  corridors: VoipGeoMosArc[];
  regions: VoipGeoRegionSummary[];
}

export interface ProtocolSummaryTransportCount {
  totalObservations: number;
  confirmedCount: number;
  heuristicCount: number;
  totalBytes?: number;
}

export interface ProtocolSummaryItem {
  protocol: string;
  protocolRole: string;
  totalObservations: number;
  confirmedCount: number;
  heuristicCount: number;
  totalBytes?: number;
  lastSeenAt: string;
  transports?: string[];
  port443Count?: number;
  transportCounts?: Record<string, ProtocolSummaryTransportCount>;
}

export interface ProtocolReportEntry {
  protocol: string;
  protocolRole: string;
  totalPackets: number;
  totalBytes: number;
  confirmedPackets: number;
  heuristicPackets: number;
  transports: string[];
  lastSeenAt: string;
}

export interface ProtocolAnalysisJsonReport {
  reportType: 'packetscope_protocol_analysis';
  generatedAt: string;
  filters: {
    roleFilter: string;
    selectedProtocol: string | null;
  };
  totals: {
    activeProtocolsCount: number;
    totalPackets: number;
    totalBytes: number;
    confirmedPackets: number;
    heuristicPackets: number;
  };
  protocols: ProtocolReportEntry[];
}

export interface ProtocolRecentEventItem {
  id: string;
  protocol: string;
  protocolRole: string;
  dissectorConfirmed: number | boolean;
  evidence: string;
  observedAt: string;
  sensorName: string;
  srcIp: string;
  dstIp: string;
  srcPort: number | null;
  dstPort: number | null;
  transport: string | null;
}

export interface ProtocolDropdownOption {
  protocol: string;
  label: string;
  category: 'common' | 'observed';
  observationCount: number;
  description: string;
  aliases: string[];
}

export interface AlertChannelRecord {
  id: string;
  name: string;
  channelType: 'slack' | 'teams' | 'webhook' | 'email_webhook';
  endpointUrl: string;
  hasSigningSecret: boolean;
  minSeverity: 'info' | 'warning' | 'critical';
  cooldownMinutes: number;
  enabled: boolean;
  lastDispatchedAt: string | null;
  lastStatus: string | null;
  createdAt: string;
}

export interface AlertDeliveryRecord {
  id: string;
  channelId: string;
  channelName: string;
  alertId: string | null;
  dedupKey: string;
  status: string;
  httpStatus: number | null;
  errorMessage: string | null;
  deliveredAt: string;
}

export interface EndpointDossier {
  ip: string;
  isPublic: boolean;
  intel: {
    asn: string | null;
    isp: string | null;
    orgName: string | null;
    countryCode: string | null;
    countryName: string | null;
    region?: string | null;
    city: string | null;
    latitude: number | null;
    longitude: number | null;
    providerSource: string;
  } | null;
  totals: {
    packets: number;
    bytes: number;
    inboundPackets: number;
    outboundPackets: number;
    uniquePeers: number;
    firstSeenAt: string | null;
    lastSeenAt: string | null;
  };
  topProtocols: Array<{ protocol: string; packets: number; bytes: number }>;
  topApps: Array<{ appLabel: string; packets: number }>;
  tlsFingerprints: Array<{ ja3: string | null; ja4: string | null; alpn: string | null; cipherSuite: string | null; packets: number }>;
  peers: Array<{ ip: string; packets: number; bytes: number; protocols: string }>;
  recentPackets: TrafficEventItem[];
}


