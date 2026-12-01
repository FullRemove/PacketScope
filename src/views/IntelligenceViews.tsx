import React, { useCallback, useEffect, useState } from 'react';
import { Download, Lock } from 'lucide-react';
import { apiClient, formatBytes, formatTimestamp, stripCidr } from '../lib/api';
import type {
  CallDetailRecordsSummary,
  GeoMosRoleScope,
  RtpJitterAnalysisSummary,
  SensorRecord,
  StunTurnEventRecord,
  TrafficFingerprintSummary,
  VoipGeoMosHeatmapSummary,
  VoipLatencyHeatmapSummary,
} from '../types/packetscope';
import type { TlsIntelligenceSummary } from '../intelligence/tlsFingerprint';
import { useI18n } from '../i18n/I18nContext';
import { RtpJitterChart } from '../components/Charts';
import { VoipMosModule } from '../components/VoipMosModule';
import { VoipLatencyHeatmap } from '../components/VoipLatencyHeatmap';
import { VoipMosAlertConfig } from '../components/VoipMosAlertConfig';
import { VoipMosTrendChart } from '../components/VoipMosTrendChart';
import { VoipSignalingPackChart } from '../components/VoipSignalingPackChart';
import { TrafficFingerprintCard } from '../components/TrafficFingerprintCard';
import { VoipCdrTimeline } from '../components/VoipCdrTimeline';
import { VoipGeoMosHeatmap } from '../components/VoipGeoMosHeatmap';
import { ProtocolSearchDropdown } from '../components/ProtocolSearchDropdown';
import {
  buildProtocolAnalysisJsonReport,
  isVoipSectionVisibleForProtocol,
  matchesProtocolRecent,
  matchesProtocolSummary,
  projectProtocolSummaryRow,
} from '../intelligence/protocolFilter';
import type { ProtocolRecentEventItem, ProtocolSummaryItem } from '../types/packetscope';

export function ApplicationIntelligenceView({ refreshSignal }: { refreshSignal: number }) {
  const { t } = useI18n();
  const [summary, setSummary] = useState<any[]>([]);
  const [detections, setDetections] = useState<any[]>([]);
  const [categories, setCategories] = useState<any>({});
  const [cadenceFingerprints, setCadenceFingerprints] =
    useState<TrafficFingerprintSummary | null>(null);
  const [tlsIntel, setTlsIntel] = useState<TlsIntelligenceSummary | null>(null);
  const [activeCategory, setActiveCategory] = useState<string>('all');
  const [search, setSearch] = useState('');

  useEffect(() => {
    void apiClient.request('/api/applications').then((res) => {
      setSummary(res.summary || []);
      setDetections(res.detections || []);
      setCategories(res.categories || {});
      setCadenceFingerprints(res.cadenceFingerprints || null);
      setTlsIntel(res.tlsFingerprintSummary || null);
    });
  }, [refreshSignal]);

  const categoryLabel = (cat: string) => {
    switch (cat) {
      case 'voip_video':
        return t('appsCatVoipVideo');
      case 'messaging_chat':
        return t('appsCatMessagingChat');
      case 'cloud_infra':
      case 'network_service':
        return t('appsCatCloudNetwork');
      case 'unclassified':
        return t('appsCatUnclassified');
      default:
        return cat;
    }
  };

  const roleLabel = (role: string) => {
    switch (role) {
      case 'voip_signaling':
        return t('roleVoipSignaling');
      case 'media_stream':
        return t('roleMediaStream');
      case 'nat_traversal':
        return t('roleNatTraversal');
      case 'chat_signaling':
        return t('roleChatSignaling');
      case 'dns_lookup':
        return t('roleDnsLookup');
      case 'unclassified':
        return t('roleUnclassified');
      default:
        return t('roleEncryptedSession');
    }
  };

  const categoryColor = (cat: string) => {
    if (cat === 'voip_video') return 'text-emerald-400';
    if (cat === 'messaging_chat') return 'text-blue-400';
    if (cat === 'unclassified') return 'text-slate-400';
    return 'text-amber-400';
  };

  const matchesFilter = (itemCat: string, textFields: Array<string | null | undefined>) => {
    if (activeCategory === 'cloud_network') {
      if (itemCat !== 'cloud_infra' && itemCat !== 'network_service') return false;
    } else if (activeCategory !== 'all' && itemCat !== activeCategory) {
      return false;
    }
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return textFields.some((f) => (f || '').toLowerCase().includes(q));
  };

  const filteredSummary = summary.filter((row) => matchesFilter(row.category, [row.appName, row.confidence]));
  const filteredDetections = detections.filter((d) =>
    matchesFilter(d.category, [d.appName, d.evidenceSource, d.protocol, d.sensorName])
  );

  const filterTabs = [
    ['all', t('appsCatAll')],
    ['voip_video', t('appsCatVoipVideo')],
    ['messaging_chat', t('appsCatMessagingChat')],
    ['cloud_network', t('appsCatCloudNetwork')],
    ['unclassified', t('appsCatUnclassified')],
  ] as const;

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('appsTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('appsSubtitle')}
          </p>
        </div>
      </div>

      {/* VoIP, Video Calling & Messaging KPI Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('appsKpiVoipTitle')}</p>
          <p className="ps-kpi-value text-emerald-400" dir="ltr">
            {(categories.voipVideoPackets ?? 0).toLocaleString()}
          </p>
          <p className="ps-kpi-sub">
            {t('appsKpiVoipSub', { count: categories.voipVideoApps ?? 0 })}
          </p>
        </div>

        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('appsKpiChatTitle')}</p>
          <p className="ps-kpi-value text-blue-400" dir="ltr">
            {(categories.messagingChatPackets ?? 0).toLocaleString()}
          </p>
          <p className="ps-kpi-sub">
            {t('appsKpiChatSub', { count: categories.messagingChatApps ?? 0 })}
          </p>
        </div>

        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('appsKpiSignalingTitle')}</p>
          <p className="ps-kpi-value text-white" dir="ltr">
            {(categories.signalingPackets ?? 0).toLocaleString()}
          </p>
          <p className="ps-kpi-sub">{t('appsKpiSignalingSub')}</p>
        </div>

        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('appsKpiMediaTitle')}</p>
          <p className="ps-kpi-value text-amber-400" dir="ltr">
            {(categories.mediaStreamPackets ?? 0).toLocaleString()}
          </p>
          <p className="ps-kpi-sub">{t('appsKpiMediaSub')}</p>
        </div>
      </div>

      {/* Category Filter Tabs & Search */}
      <div className="ps-panel flex flex-wrap items-center justify-between gap-3 p-3.5">
        <div className="flex flex-wrap items-center gap-2">
          {filterTabs.map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setActiveCategory(id)}
              className={`ps-filter-chip ${
                activeCategory === id ? 'ps-filter-chip-active' : ''
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t('appsSearchPlaceholder')}
          aria-label={t('appsSearchPlaceholder')}
          className="ps-input px-3 py-1.5 w-full sm:w-64"
        />
      </div>

      <div className="ps-panel grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-[var(--ps-border-subtle)] text-xs">
        <div className="p-4">
          <p className="font-medium text-emerald-400">{t('confHighTitle')}</p>
          <p className="text-slate-400 mt-1 leading-relaxed">{t('confHighDesc')}</p>
        </div>
        <div className="p-4">
          <p className="font-medium text-blue-400">{t('confMediumTitle')}</p>
          <p className="text-slate-400 mt-1 leading-relaxed">{t('confMediumDesc')}</p>
        </div>
        <div className="p-4">
          <p className="font-medium text-amber-400">{t('confLowTitle')}</p>
          <p className="text-slate-400 mt-1 leading-relaxed">{t('confLowDesc')}</p>
        </div>
        <div className="p-4">
          <p className="font-medium text-slate-300">{t('confUnclassTitle')}</p>
          <p className="text-slate-400 mt-1 leading-relaxed">{t('confUnclassDesc')}</p>
        </div>
      </div>

      <div className="space-y-5">
        <TrafficFingerprintCard fingerprints={cadenceFingerprints} />

        {/* TLS Fingerprint Intelligence (JA3 / JA4 & ALPN) */}
        <section className="ps-panel p-5 space-y-4" data-testid="tls-fingerprint-intel">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="ps-section-title flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <span>{t('tlsIntelTitle')}</span>
              </h3>
              <p className="text-xs text-slate-400 mt-0.5">{t('tlsIntelSubtitle')}</p>
            </div>
          </div>

          <div className="ps-metric-strip grid-cols-2 lg:grid-cols-4">
            <div>
              <p className="text-[11px] text-slate-400">{t('tlsKpiTotal')}</p>
              <p className="font-mono tabular-nums text-lg font-semibold text-white mt-0.5" dir="ltr">
                {(tlsIntel?.totalTlsPackets ?? 0).toLocaleString()}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">{t('tlsKpiFingerprinted')}</p>
              <p className="font-mono tabular-nums text-lg font-semibold text-cyan-400 mt-0.5" dir="ltr">
                {(tlsIntel?.fingerprintedPackets ?? 0).toLocaleString()}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">{t('tlsKpiNoSni')}</p>
              <p className="font-mono tabular-nums text-lg font-semibold text-amber-400 mt-0.5" dir="ltr">
                {(tlsIntel?.echOrNoSniPackets ?? 0).toLocaleString()}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">{t('tlsKpiUnique')}</p>
              <p className="font-mono tabular-nums text-lg font-semibold text-emerald-400 mt-0.5" dir="ltr">
                {(tlsIntel?.uniqueFingerprints ?? 0).toLocaleString()}
              </p>
            </div>
          </div>

          {tlsIntel && tlsIntel.alpnDistribution.length > 0 && (
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-xs">
              <span className="text-slate-400 font-medium">{t('tlsAlpnDist')}:</span>
              {tlsIntel.alpnDistribution.map((item) => (
                <span key={item.alpn} className="font-mono text-slate-200" dir="ltr">
                  {item.alpn} <span className="text-slate-500">({item.packets})</span>
                </span>
              ))}
            </div>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-2.5 pe-3 font-medium text-start">JA4 / JA3</th>
                  <th className="py-2.5 px-3 font-medium text-start">ALPN</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('tlsCipherCol')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('tlsClientFamilyCol')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('tlsSampleSniCol')}</th>
                  <th className="py-2.5 ps-3 font-medium text-end">{t('trafficPacketsCol')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                {!tlsIntel || tlsIntel.fingerprints.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      {t('tlsEmpty')}
                    </td>
                  </tr>
                ) : (
                  tlsIntel.fingerprints.map((fp) => (
                    <tr key={fp.fingerprintKey} className="ps-tr">
                      <td className="py-2.5 pe-3 font-mono text-cyan-300 max-w-[280px] truncate" dir="ltr" title={[fp.ja4, fp.ja3].filter(Boolean).join(' · ')}>
                        {fp.ja4 || fp.ja3 || '—'}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-200 whitespace-nowrap" dir="ltr">
                        {fp.alpn || '—'}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-400 max-w-[180px] truncate" dir="ltr">
                        {[fp.tlsVersion, fp.cipherSuite].filter(Boolean).join(' · ') || '—'}
                      </td>
                      <td className="py-2.5 px-3 text-slate-200 whitespace-nowrap">
                        {fp.clientFamily}
                        {fp.topApps.length > 0 && (
                          <span className="text-slate-500 ms-1.5">· {fp.topApps.join(', ')}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-300 max-w-[160px] truncate" dir="ltr">
                        {fp.sampleSni || `(${fp.sniMissingCount} ECH/No SNI)`}
                      </td>
                      <td className="py-2.5 ps-3 font-mono tabular-nums text-end text-slate-200 whitespace-nowrap" dir="ltr">
                        {fp.packetCount} ({formatBytes(fp.totalBytes)})
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-4">{t('appsBreakdownTitle')}</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-2.5 pe-3 font-medium text-start">{t('colApplication')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('appsCategoryCol')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('colConfidence')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('appsModeCol')}</th>
                  <th className="py-2.5 ps-3 font-medium text-end">{t('trafficPacketsCol')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                {filteredSummary.length === 0 ? (
                  <tr><td colSpan={5} className="py-8 text-center text-slate-500">{t('appsNoTelemetry')}</td></tr>
                ) : (
                  filteredSummary.map((row, idx) => (
                    <tr key={`${row.appName}-${row.confidence}-${idx}`} className="ps-tr">
                      <td className="py-2.5 pe-3 text-slate-200 font-medium whitespace-nowrap">{row.appName}</td>
                      <td className={`py-2.5 px-3 font-medium whitespace-nowrap ${categoryColor(row.category)}`}>
                        {categoryLabel(row.category)}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-300 whitespace-nowrap" dir="ltr">
                        {row.confidence}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">{row.classificationMode}</td>
                      <td className="py-2.5 ps-3 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap" dir="ltr">
                        {row.packetCount} ({formatBytes(row.byteCount)})
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-4">{t('appsEvidenceLogTitle')}</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-2.5 pe-3 font-medium text-start">{t('colTimestamp')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('colApplication')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('appsRoleCol')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('appsEvidenceSourceCol')}</th>
                  <th className="py-2.5 px-3 font-medium text-start">{t('colSensor')}</th>
                  <th className="py-2.5 ps-3 font-medium text-start">{t('appsModeConfidenceCol')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                {filteredDetections.length === 0 ? (
                  <tr><td colSpan={6} className="py-8 text-center text-slate-500">{t('appsNoRecords')}</td></tr>
                ) : (
                  filteredDetections.map((d) => (
                    <tr key={d.id} className="ps-tr">
                      <td className="py-2.5 pe-3 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">{formatTimestamp(d.observedAt)}</td>
                      <td className="py-2.5 px-3 text-slate-200 font-medium whitespace-nowrap">{d.appName}</td>
                      <td className={`py-2.5 px-3 whitespace-nowrap font-medium ${categoryColor(d.category)}`}>
                        {roleLabel(d.communicationRole)}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 max-w-[340px] truncate" dir="ltr">{d.evidenceSource}</td>
                      <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">{d.sensorName}</td>
                      <td className="py-2.5 ps-3 font-mono text-slate-300 whitespace-nowrap" dir="ltr">
                        {d.classificationMode} · {d.confidence}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ProtocolAnalysisView({
  refreshSignal,
  onInspectIp,
}: {
  refreshSignal: number;
  onInspectIp?: (ip: string) => void;
}) {
  const { t } = useI18n();
  const [summary, setSummary] = useState<ProtocolSummaryItem[]>([]);
  const [recent, setRecent] = useState<ProtocolRecentEventItem[]>([]);
  const [commsSummary, setCommsSummary] = useState<any>({});
  const [rtpJitter, setRtpJitter] = useState<RtpJitterAnalysisSummary | null>(null);
  const [latencyHeatmap, setLatencyHeatmap] = useState<VoipLatencyHeatmapSummary | null>(null);
  const [callDetailRecords, setCallDetailRecords] =
    useState<CallDetailRecordsSummary | null>(null);
  const [geoMosHeatmap, setGeoMosHeatmap] = useState<VoipGeoMosHeatmapSummary | null>(null);
  const [geoMosHeatmapScopes, setGeoMosHeatmapScopes] =
    useState<Record<GeoMosRoleScope, VoipGeoMosHeatmapSummary> | null>(null);
  const [refreshingGeo, setRefreshingGeo] = useState(false);
  const [selectedStreamKey, setSelectedStreamKey] = useState<string>('');
  const [roleFilter, setRoleFilter] = useState<string>('all');
  const [selectedProtocol, setSelectedProtocol] = useState<string>('');

  const loadProtocols = useCallback(async (refreshGeo = false) => {
    if (refreshGeo) setRefreshingGeo(true);
    try {
      const url = refreshGeo ? '/api/protocols?refreshGeo=1' : '/api/protocols';
      const res = await apiClient.request(url);
      setSummary(res.summary || []);
      setRecent(res.recent || []);
      setCommsSummary(res.commsSummary || {});
      const jitterData: RtpJitterAnalysisSummary | null = res.rtpJitter || null;
      setRtpJitter(jitterData);
      setLatencyHeatmap(res.latencyHeatmap || null);
      setCallDetailRecords(res.callDetailRecords || null);
      setGeoMosHeatmap(res.geoMosHeatmap || null);
      setGeoMosHeatmapScopes(res.geoMosHeatmapScopes || null);
      if (jitterData?.streams?.length) {
        setSelectedStreamKey((prev) =>
          jitterData.streams.some((s) => s.streamKey === prev)
            ? prev
            : jitterData.streams[0].streamKey
        );
      } else {
        setSelectedStreamKey('');
      }
    } finally {
      if (refreshGeo) setRefreshingGeo(false);
    }
  }, []);

  useEffect(() => {
    void loadProtocols(false);
  }, [loadProtocols, refreshSignal]);

  const handleSelectHeatmapEndpoint = (srcIp: string, dstIp: string, protocol: string) => {
    const match = rtpJitter?.streams?.find(
      (s) => s.srcIp === srcIp && s.dstIp === dstIp && s.protocol === protocol
    );
    if (match) {
      setSelectedStreamKey(match.streamKey);
    }
  };

  const roleLabel = (role: string) => {
    switch (role) {
      case 'voip_signaling':
        return t('roleVoipSignaling');
      case 'media_transport':
        return t('roleMediaStream');
      case 'nat_traversal':
        return t('roleNatTraversal');
      case 'chat_signaling':
        return t('roleChatSignaling');
      case 'network_control':
        return t('roleDnsLookup');
      default:
        return t('roleEncryptedSession');
    }
  };

  const roleColor = (role: string) => {
    if (role === 'voip_signaling') return 'text-emerald-400';
    if (role === 'nat_traversal') return 'text-blue-400';
    if (role === 'media_transport') return 'text-amber-400';
    if (role === 'chat_signaling') return 'text-cyan-400';
    return 'text-slate-400';
  };

  const matchesRole = (role: string) => {
    if (roleFilter === 'all') return true;
    if (roleFilter === 'voip_media') {
      return role === 'voip_signaling' || role === 'media_transport' || role === 'nat_traversal';
    }
    if (roleFilter === 'chat') return role === 'chat_signaling';
    return role === 'network_control' || role === 'encrypted_transport';
  };

  const handleSelectProtocol = (nextProto: string) => {
    setSelectedProtocol(nextProto);
    if (nextProto && roleFilter !== 'all') {
      const hasMatchInRole =
        summary.some((s) => matchesRole(s.protocolRole) && matchesProtocolSummary(s, nextProto)) ||
        recent.some((r) => matchesRole(r.protocolRole) && matchesProtocolRecent(r, nextProto));
      if (!hasMatchInRole) {
        setRoleFilter('all');
      }
    }
  };

  const filteredSummary = summary
    .filter((s) => matchesRole(s.protocolRole) && matchesProtocolSummary(s, selectedProtocol))
    .map((s) => projectProtocolSummaryRow(s, selectedProtocol));

  const filteredRecent = recent.filter(
    (r) => matchesRole(r.protocolRole) && matchesProtocolRecent(r, selectedProtocol)
  );

  const showVoipSection =
    (roleFilter === 'all' || roleFilter === 'voip_media') &&
    isVoipSectionVisibleForProtocol(selectedProtocol);

  const hasActiveFilter = roleFilter !== 'all' || Boolean(selectedProtocol);

  const clearAllFilters = () => {
    setRoleFilter('all');
    setSelectedProtocol('');
  };

  const handleDownloadReport = () => {
    const report = buildProtocolAnalysisJsonReport({
      protocols: filteredSummary,
      roleFilter,
      selectedProtocol,
    });
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'packetscope-protocol-report.json';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="ps-page-header sm:flex-nowrap">
        <div className="min-w-0 flex-1">
          <h2 className="ps-page-title">{t('protoTitle')}</h2>
          <p className="ps-page-subtitle max-w-4xl">
            {t('protoSubtitle')}
          </p>
        </div>
        <button
          type="button"
          onClick={handleDownloadReport}
          data-testid="protocol-download-report-btn"
          className="ps-btn-secondary shrink-0"
        >
          <Download className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{t('protoDownloadReportBtn')}</span>
        </button>
      </div>

      {/* VoIP & Chat Protocol Highlights */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('protoKpiSip')}</p>
          <p className="ps-kpi-value text-emerald-400" dir="ltr">
            {(commsSummary.voipSignalingPackets ?? 0).toLocaleString()}
          </p>
        </div>
        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('protoKpiNat')}</p>
          <p className="ps-kpi-value text-blue-400" dir="ltr">
            {(commsSummary.natTraversalPackets ?? 0).toLocaleString()}
          </p>
        </div>
        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('protoKpiMedia')}</p>
          <p className="ps-kpi-value text-amber-400" dir="ltr">
            {(commsSummary.mediaTransportPackets ?? 0).toLocaleString()}
          </p>
        </div>
        <div className="ps-kpi-card">
          <p className="ps-kpi-label">{t('protoKpiChat')}</p>
          <p className="ps-kpi-value text-cyan-400" dir="ltr">
            {(commsSummary.chatSignalingPackets ?? 0).toLocaleString()}
          </p>
        </div>
      </div>

      {/* Protocol Role Filter Bar & Searchable Network Protocol Filter */}
      <div className="ps-panel p-3.5 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              ['all', t('protoFilterAll')],
              ['voip_media', t('protoFilterVoipMedia')],
              ['chat', t('protoFilterChat')],
              ['core', t('protoFilterCore')],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setRoleFilter(id)}
              className={`ps-filter-chip ${
                roleFilter === id ? 'ps-filter-chip-active' : ''
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2.5 border-t border-[var(--ps-border-subtle)]">
          <ProtocolSearchDropdown
            summary={summary}
            recent={recent}
            selectedProtocol={selectedProtocol}
            onSelectProtocol={handleSelectProtocol}
          />

          {hasActiveFilter && (
            <div
              className="flex flex-wrap items-center gap-3 text-xs text-slate-400"
              data-testid="protocol-active-filter-bar"
            >
              <span>
                {t('protoFilterShowing', {
                  protocols: filteredSummary.length,
                  events: filteredRecent.length,
                })}
                {selectedProtocol && (
                  <>
                    <span aria-hidden="true" className="mx-1.5 text-slate-600">
                      ·
                    </span>
                    <span className="font-mono font-semibold text-blue-300" dir="ltr">
                      {selectedProtocol}
                    </span>
                  </>
                )}
              </span>
              <button
                type="button"
                onClick={clearAllFilters}
                className="text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
              >
                {t('protoDropdownClear')}
              </button>
            </div>
          )}
        </div>
      </div>

      {/* RTP VoIP Jitter & Mean Opinion Score (MOS) Analysis */}
      {showVoipSection && (
        <div className="space-y-6">
          <RtpJitterChart
            analysis={rtpJitter}
            selectedStreamKey={selectedStreamKey}
            onSelectStream={setSelectedStreamKey}
          />
          <VoipMosModule
            analysis={rtpJitter}
            selectedStreamKey={selectedStreamKey}
            onSelectStream={setSelectedStreamKey}
          />
          <VoipMosTrendChart
            analysis={rtpJitter}
            selectedStreamKey={selectedStreamKey}
            onSelectStream={setSelectedStreamKey}
          />
          <VoipMosAlertConfig analysis={rtpJitter} refreshSignal={refreshSignal} />
          <VoipLatencyHeatmap
            heatmap={latencyHeatmap}
            onSelectEndpoint={handleSelectHeatmapEndpoint}
          />
          <VoipGeoMosHeatmap
            heatmap={geoMosHeatmap}
            scopes={geoMosHeatmapScopes}
            onRefreshGeo={() => void loadProtocols(true)}
            refreshingGeo={refreshingGeo}
            onSelectStream={setSelectedStreamKey}
            onInspectIp={onInspectIp}
          />
          <VoipSignalingPackChart summary={filteredSummary} />
          <VoipCdrTimeline cdr={callDetailRecords} onInspectIp={onInspectIp} />
        </div>
      )}

      <div className="ps-panel p-5 overflow-x-auto" data-testid="protocol-summary-section">
        <h3 className="ps-section-title mb-3">{t('protoSummaryTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-4 font-medium text-start">{t('colProtocol')}</th>
              <th className="py-2.5 px-4 font-medium text-start">{t('protoRoleCol')}</th>
              <th className="py-2.5 px-4 font-medium text-end">{t('protoTotalObsCol')}</th>
              <th className="py-2.5 px-4 font-medium text-end">{t('trafficBytesCol')}</th>
              <th className="py-2.5 px-4 font-medium text-end">{t('protoConfirmedCol')}</th>
              <th className="py-2.5 px-4 font-medium text-end">{t('protoHeuristicCol')}</th>
              <th className="py-2.5 ps-4 font-medium text-start">{t('trafficLastSeen')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {filteredSummary.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-slate-500">
                  {selectedProtocol && summary.length > 0 ? (
                    <div className="space-y-2">
                      <p>{t('protoFilteredEmpty', { protocol: selectedProtocol })}</p>
                      <button
                        type="button"
                        onClick={clearAllFilters}
                        className="ps-btn-ghost text-blue-400 hover:text-blue-300"
                      >
                        {t('protoDropdownClear')}
                      </button>
                    </div>
                  ) : (
                    t('protoNoDetections')
                  )}
                </td>
              </tr>
            ) : (
              filteredSummary.map((s) => (
                <tr key={s.protocol} className="ps-tr">
                  <td className="py-2.5 pe-4 font-mono font-semibold text-blue-400" dir="ltr">{s.protocol}</td>
                  <td className={`py-2.5 px-4 font-medium whitespace-nowrap ${roleColor(s.protocolRole)}`}>
                    {roleLabel(s.protocolRole)}
                  </td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-end text-slate-200" dir="ltr">{s.totalObservations}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap" dir="ltr">{formatBytes(s.totalBytes ?? 0)}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-end text-emerald-400" dir="ltr">{s.confirmedCount}</td>
                  <td className="py-2.5 px-4 font-mono tabular-nums text-end text-slate-400" dir="ltr">{s.heuristicCount}</td>
                  <td className="py-2.5 ps-4 font-mono tabular-nums text-slate-400" dir="ltr">{formatTimestamp(s.lastSeenAt)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div className="ps-panel p-5 overflow-x-auto" data-testid="protocol-recent-section">
        <h3 className="ps-section-title mb-3">{t('protoRecentTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-3 font-medium text-start">{t('colTimestamp')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('colProtocol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('protoRoleCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('protoEndpointsCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('protoVerificationCol')}</th>
              <th className="py-2.5 ps-3 font-medium text-start">{t('protoEvidenceCol')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {filteredRecent.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-500">
                  {selectedProtocol && recent.length > 0 ? (
                    <div className="space-y-2">
                      <p>{t('protoFilteredEmpty', { protocol: selectedProtocol })}</p>
                      <button
                        type="button"
                        onClick={clearAllFilters}
                        className="ps-btn-ghost text-blue-400 hover:text-blue-300"
                      >
                        {t('protoDropdownClear')}
                      </button>
                    </div>
                  ) : (
                    t('protoWaiting')
                  )}
                </td>
              </tr>
            ) : (
              filteredRecent.slice(0, 40).map((r) => (
                <tr key={r.id} className="ps-tr">
                  <td className="py-2.5 pe-3 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">{formatTimestamp(r.observedAt)}</td>
                  <td className="py-2.5 px-3 font-mono font-medium text-blue-400" dir="ltr">{r.protocol}</td>
                  <td className={`py-2.5 px-3 whitespace-nowrap font-medium ${roleColor(r.protocolRole)}`}>
                    {roleLabel(r.protocolRole)}
                  </td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-slate-300 whitespace-nowrap" dir="ltr">
                    {onInspectIp ? (
                      <>
                        <button
                          type="button"
                          onClick={() => onInspectIp(stripCidr(r.srcIp))}
                          className="text-blue-300 hover:text-blue-200 hover:underline rounded"
                        >
                          {stripCidr(r.srcIp)}
                        </button>
                        :{r.srcPort ?? 0} →{' '}
                        <button
                          type="button"
                          onClick={() => onInspectIp(stripCidr(r.dstIp))}
                          className="text-emerald-300 hover:text-emerald-200 hover:underline rounded"
                        >
                          {stripCidr(r.dstIp)}
                        </button>
                        :{r.dstPort ?? 0}
                      </>
                    ) : (
                      `${stripCidr(r.srcIp)}:${r.srcPort ?? 0} → ${stripCidr(r.dstIp)}:${r.dstPort ?? 0}`
                    )}
                  </td>
                  <td className="py-2.5 px-3 whitespace-nowrap">
                    <span className={r.dissectorConfirmed ? 'text-emerald-400 font-mono' : 'text-amber-400 font-mono'}>
                      {r.dissectorConfirmed ? t('protoStatusConfirmed') : t('protoStatusHeuristic')}
                    </span>
                  </td>
                  <td className="py-2.5 ps-3 text-slate-300">{r.evidence}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function StunTurnView({ refreshSignal }: { refreshSignal: number }) {
  const { t, lang } = useI18n();
  const [counters, setCounters] = useState<any>({});
  const [events, setEvents] = useState<StunTurnEventRecord[]>([]);
  const [udpFlows, setUdpFlows] = useState<any[]>([]);
  const [sensors, setSensors] = useState<SensorRecord[]>([]);
  const [privacyNotice, setPrivacyNotice] = useState('');

  const [sensorId, setSensorId] = useState('');
  const [category, setCategory] = useState('');
  const [confidence, setConfidence] = useState('');
  const [messageType, setMessageType] = useState('');
  const [srcIp, setSrcIp] = useState('');
  const [dstIp, setDstIp] = useState('');

  const loadData = useCallback(async () => {
    const params = new URLSearchParams();
    if (sensorId) params.set('sensorId', sensorId);
    if (category) params.set('category', category);
    if (confidence) params.set('confidence', confidence);
    if (messageType.trim()) params.set('messageType', messageType.trim());
    if (srcIp.trim()) params.set('srcIp', srcIp.trim());
    if (dstIp.trim()) params.set('dstIp', dstIp.trim());

    const [stunRes, sensorRes] = await Promise.all([
      apiClient.request(`/api/stun-turn?${params.toString()}`),
      apiClient.request('/api/sensors'),
    ]);
    setCounters(stunRes.counters || {});
    setEvents(stunRes.events || []);
    setUdpFlows(stunRes.udpFlows || []);
    setPrivacyNotice(stunRes.privacyNotice || '');
    setSensors(sensorRes.items || []);
  }, [sensorId, category, confidence, messageType, srcIp, dstIp]);

  useEffect(() => {
    void loadData();
  }, [loadData, refreshSignal]);

  const categoryLabel = (cat: string) => {
    switch (cat) {
      case 'confirmed_stun':
        return t('stunConfirmedStun');
      case 'confirmed_turn':
        return t('stunConfirmedTurn');
      case 'suspected_webrtc':
        return t('stunSuspectedWebrtc');
      case 'unclassified_udp':
        return t('stunUnclassifiedUdp');
      default:
        return cat;
    }
  };

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('stunTitle')}</h2>
          <p className="ps-page-subtitle">
            {lang === 'en' && privacyNotice ? privacyNotice : t('stunSubtitleFallback')}
          </p>
        </div>
      </div>

      {/* Category & Message Counters */}
      <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
        {[
          [t('stunConfirmedStun'), counters.confirmedStunPackets ?? 0, 'text-emerald-400'],
          [t('stunConfirmedTurn'), counters.confirmedTurnPackets ?? 0, 'text-blue-400'],
          [t('stunSuspectedWebrtc'), counters.suspectedWebrtcFlows ?? 0, 'text-amber-400'],
          [t('stunUnclassifiedUdp'), counters.unclassifiedUdpFlows ?? 0, 'text-slate-300'],
          [t('stunBindingReq'), counters.bindingRequests ?? 0, 'text-white'],
          [t('stunBindingResp'), counters.bindingResponses ?? 0, 'text-white'],
          [t('stunTurnAlloc'), counters.turnAllocations ?? 0, 'text-white'],
        ].map(([label, val, color]) => (
          <div key={String(label)} className="ps-kpi-card p-3.5">
            <p className="ps-kpi-label">{label}</p>
            <p className={`font-mono tabular-nums text-xl font-semibold mt-1.5 ${color}`} dir="ltr">{val}</p>
          </div>
        ))}
      </div>

      {/* Filters */}
      <div className="ps-panel p-4 grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <select
          aria-label={t('colSensor')}
          value={sensorId}
          onChange={(e) => setSensorId(e.target.value)}
          className="ps-select px-3 py-2"
        >
          <option value="">{t('commonAllSensors')}</option>
          {sensors.map((s) => (
            <option key={s.id} value={s.id}>{s.name}</option>
          ))}
        </select>

        <select
          aria-label={t('stunCategoryCol')}
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="ps-select px-3 py-2"
        >
          <option value="">{t('stunAllCategories')}</option>
          <option value="confirmed_stun">{t('stunConfirmedStun')}</option>
          <option value="confirmed_turn">{t('stunConfirmedTurn')}</option>
          <option value="suspected_webrtc">{t('stunSuspectedWebrtc')}</option>
          <option value="unclassified_udp">{t('stunUnclassifiedUdp')}</option>
        </select>

        <select
          aria-label={t('colConfidence')}
          value={confidence}
          onChange={(e) => setConfidence(e.target.value)}
          className="ps-select px-3 py-2"
        >
          <option value="">{t('stunAllConfidence')}</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="UNCLASSIFIED">UNCLASSIFIED</option>
        </select>

        <input
          type="text"
          aria-label={t('stunMsgTypeCol')}
          value={messageType}
          onChange={(e) => setMessageType(e.target.value)}
          placeholder={t('stunMsgPlaceholder')}
          className="ps-input px-3 py-2"
        />

        <input
          type="text"
          dir="ltr"
          aria-label={t('stunSrcEndpointCol')}
          value={srcIp}
          onChange={(e) => setSrcIp(e.target.value)}
          placeholder={t('stunSrcPlaceholder')}
          className="ps-input px-3 py-2 font-mono"
        />

        <input
          type="text"
          dir="ltr"
          aria-label={t('stunDstEndpointCol')}
          value={dstIp}
          onChange={(e) => setDstIp(e.target.value)}
          placeholder={t('stunDstPlaceholder')}
          className="ps-input px-3 py-2 font-mono"
        />
      </div>

      {/* STUN/TURN Timeline Table */}
      <div className="ps-panel p-5 overflow-x-auto">
        <h3 className="ps-section-title mb-3">{t('stunTimelineTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-2 font-medium text-start">{t('colTimestamp')}</th>
              <th className="py-2.5 px-2 font-medium text-start">{t('colSensor')}</th>
              <th className="py-2.5 px-2 font-medium text-start">{t('stunCategoryCol')}</th>
              <th className="py-2.5 px-2 font-medium text-start">{t('stunMsgTypeCol')}</th>
              <th className="py-2.5 px-2 font-medium text-start">{t('protoEndpointsCol')}</th>
              <th className="py-2.5 px-2 font-medium text-start">{t('stunAttributesCol')}</th>
              <th className="py-2.5 px-2 font-medium text-start">{t('protoEvidenceCol')}</th>
              <th className="py-2.5 ps-2 font-medium text-start">{t('colConfidence')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {events.length === 0 ? (
              <tr>
                <td colSpan={8} className="py-10 text-center text-slate-500">
                  {t('stunEmpty')}
                </td>
              </tr>
            ) : (
              events.map((ev) => (
                <tr key={ev.id} className="ps-tr">
                  <td className="py-2.5 pe-2 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">
                    {formatTimestamp(ev.observedAt)}
                  </td>
                  <td className="py-2.5 px-2 text-slate-300 whitespace-nowrap">{ev.sensorName}</td>
                  <td className="py-2.5 px-2 font-mono whitespace-nowrap">
                    <span
                      className={
                        ev.category === 'confirmed_stun'
                          ? 'text-emerald-400'
                          : ev.category === 'confirmed_turn'
                          ? 'text-blue-400'
                          : ev.category === 'suspected_webrtc'
                          ? 'text-amber-400'
                          : 'text-slate-400'
                      }
                    >
                      {categoryLabel(ev.category)}
                    </span>
                  </td>
                  <td className="py-2.5 px-2 text-slate-200 font-medium whitespace-nowrap">{ev.messageType}</td>
                  <td className="py-2.5 px-2 font-mono tabular-nums text-slate-200 whitespace-nowrap" dir="ltr">
                    {stripCidr(ev.srcIp)}:{ev.srcPort ?? 0} → {stripCidr(ev.dstIp)}:{ev.dstPort ?? 0}
                  </td>
                  <td className="py-2.5 px-2 font-mono text-slate-400 max-w-[150px] truncate" dir="ltr">
                    {ev.attributesMeta || '—'}
                  </td>
                  <td className="py-2.5 px-2 text-slate-300 max-w-[180px] truncate">{ev.evidence}</td>
                  <td className="py-2.5 ps-2 font-mono text-slate-300 whitespace-nowrap" dir="ltr">{ev.confidence}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* UDP Flow Summaries */}
      <div className="ps-panel p-5 overflow-x-auto">
        <h3 className="ps-section-title mb-3">{t('stunUdpSummaryTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-3 font-medium text-start">{t('colSensor')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('stunSrcEndpointCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('stunDstEndpointCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('colProtocol')}</th>
              <th className="py-2.5 px-3 font-medium text-end">{t('trafficPacketsCol')}</th>
              <th className="py-2.5 ps-3 font-medium text-start">{t('stunLastObservedCol')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {udpFlows.length === 0 ? (
              <tr><td colSpan={6} className="py-6 text-center text-slate-500">{t('stunNoUdpFlows')}</td></tr>
            ) : (
              udpFlows.map((f, idx) => (
                <tr key={idx} className="ps-tr">
                  <td className="py-2.5 pe-3 text-slate-300">{f.sensorName}</td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-slate-200" dir="ltr">{stripCidr(f.srcIp)}:{f.srcPort ?? 0}</td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-slate-200" dir="ltr">{stripCidr(f.dstIp)}:{f.dstPort ?? 0}</td>
                  <td className="py-2.5 px-3 font-mono font-medium text-blue-400" dir="ltr">{f.protocol}</td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-end text-slate-300" dir="ltr">{f.packetCount}</td>
                  <td className="py-2.5 ps-3 font-mono tabular-nums text-slate-400" dir="ltr">{formatTimestamp(f.lastSeenAt)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
