import React from 'react';
import { RefreshCw } from 'lucide-react';
import type { NavSection, OverviewResponse, TrafficEventItem } from '../types/packetscope';
import { formatBytes, formatRelativeTime, formatTimestamp, stripCidr } from '../lib/api';
import { HorizontalDistributionList, RealtimeLast60mChart, TrafficVolumeChart } from '../components/Charts';
import { useI18n } from '../i18n/I18nContext';

interface OverviewViewProps {
  data: OverviewResponse | null;
  liveFeed: TrafficEventItem[];
  loading: boolean;
  onRefresh: () => void;
  onNavigate: (section: NavSection) => void;
  onInspectIp?: (ip: string) => void;
}

export function OverviewView({ data, liveFeed, loading, onRefresh, onNavigate, onInspectIp }: OverviewViewProps) {
  const { t } = useI18n();
  const kpis = data?.kpis;
  const feedRows = liveFeed.length > 0 ? liveFeed : data?.recentFeed || [];
  const isInitialLoad = loading && !data;

  const statusLabel = (status: string) => {
    switch (status) {
      case 'online':
        return t('statusOnline');
      case 'error':
        return t('statusError');
      case 'warning':
        return t('statusWarning');
      case 'paused':
        return t('statusPaused');
      default:
        return t('statusOffline');
    }
  };

  const severityLabel = (sev: string) => {
    if (sev === 'critical') return t('alertsSevCrit');
    if (sev === 'warning') return t('alertsSevWarn');
    return t('alertsSevInfo');
  };

  const metricCards = [
    {
      label: t('kpiPackets24h'),
      value: (kpis?.packets24h ?? 0).toLocaleString(),
      sub: t('kpiPktPerSec', { rate: kpis?.packetsPerSecond ?? 0 }),
      accent: 'text-white',
    },
    {
      label: t('kpiActiveSensors'),
      value: `${kpis?.activeSensors ?? 0} / ${kpis?.registeredSensors ?? 0}`,
      sub: t('kpiAuthorizedAgents'),
      accent: 'text-emerald-400',
    },
    {
      label: t('kpiUniqueIps'),
      value: `${kpis?.uniqueSrcIps ?? 0} / ${kpis?.uniqueDstIps ?? 0}`,
      sub: t('kpiNormalizedHosts'),
      accent: 'text-white',
    },
    {
      label: t('kpiDetectedApps'),
      value: (kpis?.detectedApplications ?? 0).toLocaleString(),
      sub: t('kpiUnclassifiedCount', { count: (kpis?.unclassifiedPackets ?? 0).toLocaleString() }),
      accent: 'text-blue-400',
    },
    {
      label: t('kpiConfirmedStun'),
      value: (kpis?.confirmedStunPackets ?? 0).toLocaleString(),
      sub: t('kpiDissectorRfc'),
      accent: 'text-emerald-400',
    },
    {
      label: t('kpiConfirmedTurn'),
      value: (kpis?.confirmedTurnPackets ?? 0).toLocaleString(),
      sub: t('kpiSuspectedWebrtcCount', { count: (kpis?.suspectedWebrtcFlows ?? 0).toLocaleString() }),
      accent: 'text-amber-400',
    },
  ];

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('overviewTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('overviewLastPacket')}{' '}
            <span className="font-mono text-slate-300" dir="ltr">
              {kpis?.lastPacketAt ? formatTimestamp(kpis.lastPacketAt) : t('commonNever')}
            </span>
            <span className="mx-2 text-slate-600" aria-hidden="true">·</span>
            {t('overviewRefreshed')}{' '}
            <span className="font-mono text-slate-300" dir="ltr">
              {data?.updatedAt ? formatTimestamp(data.updatedAt) : t('commonNever')}
            </span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="ps-btn-secondary"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>{loading ? t('overviewRefreshing') : t('overviewRefreshBtn')}</span>
          </button>
          <button
            type="button"
            onClick={() => onNavigate('sensors')}
            className="ps-btn-primary"
          >
            {t('overviewManageSensors')}
          </button>
        </div>
      </div>

      {kpis && kpis.registeredSensors === 0 && (
        <div className="ps-panel p-5 flex flex-wrap items-center justify-between gap-4 border-blue-500/25 bg-[linear-gradient(to_right,rgba(37,99,235,0.06),transparent_60%)]">
          <div>
            <h3 className="ps-section-title">{t('overviewEmptyTitle')}</h3>
            <p className="text-xs text-slate-400 mt-1 max-w-2xl leading-relaxed">
              {t('overviewEmptyDesc')}
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('sensors')}
            className="ps-btn-primary"
          >
            {t('overviewRegisterFirst')}
          </button>
        </div>
      )}

      {/* Primary KPI Grid */}
      {isInitialLoad ? (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {[0, 1, 2, 3, 4, 5].map((idx) => (
            <div key={idx} className="ps-kpi-card space-y-2.5">
              <div className="ps-skeleton h-3 w-28" />
              <div className="ps-skeleton h-7 w-24" />
              <div className="ps-skeleton h-3 w-36" />
            </div>
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {metricCards.map((card) => (
            <div key={card.label} className="ps-kpi-card">
              <p className="ps-kpi-label">{card.label}</p>
              <p className={`ps-kpi-value ${card.accent}`} dir="ltr">{card.value}</p>
              <p className="ps-kpi-sub">{card.sub}</p>
            </div>
          ))}
        </div>
      )}

      {/* VoIP, Video Calling & Messaging Highlight */}
      <div className="ps-panel p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-3 flex-1 min-w-0">
          <div className="flex flex-wrap items-baseline gap-3">
            <h3 className="ps-section-title">{t('overviewVoipStripTitle')}</h3>
            <span className="text-xs text-slate-400">
              {t('overviewActivePlatforms', {
                voip: data?.voipAndChat?.activeVoipApps ?? 0,
                chat: data?.voipAndChat?.activeMessagingApps ?? 0,
              })}
            </span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 sm:gap-0 sm:divide-x sm:divide-[var(--ps-border-subtle)] text-xs">
            <div className="sm:pe-5">
              <p className="text-[11px] text-slate-400">{t('overviewVoipPackets')}</p>
              <p className="font-mono tabular-nums text-base font-semibold text-emerald-400 mt-0.5" dir="ltr">
                {(data?.voipAndChat?.voipVideoPackets ?? 0).toLocaleString()}
              </p>
            </div>
            <div className="sm:px-5">
              <p className="text-[11px] text-slate-400">{t('overviewChatPackets')}</p>
              <p className="font-mono tabular-nums text-base font-semibold text-blue-400 mt-0.5" dir="ltr">
                {(data?.voipAndChat?.messagingChatPackets ?? 0).toLocaleString()}
              </p>
            </div>
            <div className="sm:ps-5">
              <p className="text-[11px] text-slate-400">{t('overviewSipMedia')}</p>
              <p className="font-mono tabular-nums text-base font-semibold text-amber-400 mt-0.5" dir="ltr">
                {(data?.voipAndChat?.sipAndMediaPackets ?? 0).toLocaleString()}
              </p>
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={() => onNavigate('applications')}
          className="ps-btn-secondary text-sky-300 hover:text-sky-200 self-start lg:self-center"
        >
          {t('overviewInspectComms')}
        </button>
      </div>

      {/* Real-Time Last 60 Minutes Recharts Area Chart */}
      <div className="ps-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
          <div>
            <h3 className="ps-section-title">{t('chartRealtime60mTitle')}</h3>
            <p className="text-xs text-slate-400 mt-0.5">{t('chartRealtime60mSub')}</p>
          </div>
          <span className="font-mono tabular-nums text-xs text-sky-300" dir="ltr">
            {t('chartRealtimePeak', {
              peak: Math.max(0, ...(data?.volumeLast60m || []).map((p) => p.packets)).toLocaleString(),
            })}
          </span>
        </div>
        <RealtimeLast60mChart data={data?.volumeLast60m || []} />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <div className="lg:col-span-6 ps-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="ps-section-title">{t('chartTrafficVolume')}</h3>
            <span className="text-xs text-slate-500">{t('chartHourlyMeta')}</span>
          </div>
          <TrafficVolumeChart data={data?.volumeTimeline || []} />
        </div>

        <div className="lg:col-span-3 ps-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="ps-section-title">{t('chartProtoDist')}</h3>
            <button
              type="button"
              onClick={() => onNavigate('protocols')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
            >
              {t('chartViewAll')}
            </button>
          </div>
          <HorizontalDistributionList
            items={(data?.protocolDistribution || []).map((p) => ({
              name: p.name,
              count: p.count,
              secondary: formatBytes(p.bytes),
            }))}
            accent="blue"
          />
        </div>

        <div className="lg:col-span-3 ps-panel p-5">
          <div className="flex items-center justify-between mb-4">
            <h3 className="ps-section-title">{t('chartAppClass')}</h3>
            <button
              type="button"
              onClick={() => onNavigate('applications')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
            >
              {t('chartDetails')}
            </button>
          </div>
          <HorizontalDistributionList
            items={(data?.appDistribution || []).map((a) => ({
              name: a.name,
              count: a.count,
            }))}
            accent="green"
          />
        </div>
      </div>

      {/* Live Packet Feed + Sensor Health / Alerts */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 ps-panel overflow-hidden flex flex-col">
          <div className="flex items-center justify-between px-5 py-4 border-b border-[var(--ps-border-subtle)]">
            <h3 className="ps-section-title">{t('feedTitle')}</h3>
            <button
              type="button"
              onClick={() => onNavigate('live-traffic')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
            >
              {t('feedOpenExplorer')}
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-start text-[11px] border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-2.5 ps-5 pe-1.5 font-medium text-start">{t('colTime')}</th>
                  <th className="py-2.5 px-1.5 font-medium text-start">{t('colSource')}</th>
                  <th className="py-2.5 px-1.5 font-medium text-start">{t('colDestination')}</th>
                  <th className="py-2.5 px-1.5 font-medium text-start">{t('colProtocol')}</th>
                  <th className="py-2.5 px-1.5 font-medium text-start">{t('colApplication')}</th>
                  <th className="py-2.5 ps-1.5 pe-5 font-medium text-end">{t('colSize')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                {feedRows.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-12 text-center text-slate-500 text-xs">
                      {t('feedEmpty')}
                    </td>
                  </tr>
                ) : (
                  feedRows.slice(0, 12).map((row) => {
                    const shortTime = new Date(row.observedAt).toLocaleTimeString(undefined, {
                      hour: '2-digit',
                      minute: '2-digit',
                      second: '2-digit',
                      hour12: false,
                    });
                    return (
                      <tr key={row.id} className="ps-tr">
                        <td
                          className="py-2.5 ps-5 pe-1.5 font-mono tabular-nums text-slate-400 whitespace-nowrap"
                          title={formatTimestamp(row.observedAt)}
                          dir="ltr"
                        >
                          {shortTime}
                        </td>
                        <td className="py-2.5 px-1.5 font-mono tabular-nums text-slate-200 whitespace-nowrap" dir="ltr">
                          {onInspectIp ? (
                            <button
                              type="button"
                              onClick={() => onInspectIp(stripCidr(row.srcIp))}
                              className="text-sky-300 hover:text-sky-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
                            >
                              {stripCidr(row.srcIp)}
                            </button>
                          ) : (
                            stripCidr(row.srcIp)
                          )}
                          {row.srcPort ? `:${row.srcPort}` : ''}
                        </td>
                        <td className="py-2.5 px-1.5 font-mono tabular-nums text-slate-200 whitespace-nowrap" dir="ltr">
                          {onInspectIp ? (
                            <button
                              type="button"
                              onClick={() => onInspectIp(stripCidr(row.dstIp))}
                              className="text-emerald-300 hover:text-emerald-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400 cursor-pointer"
                            >
                              {stripCidr(row.dstIp)}
                            </button>
                          ) : (
                            stripCidr(row.dstIp)
                          )}
                          {row.dstPort ? `:${row.dstPort}` : ''}
                        </td>
                        <td className="py-2.5 px-1.5 font-mono font-medium text-blue-400 whitespace-nowrap" dir="ltr">{row.protocol}</td>
                        <td className="py-2.5 px-1.5 text-slate-200 whitespace-nowrap max-w-[165px] truncate">
                          {row.appLabel}
                          <span className="text-slate-500 ms-1" dir="ltr">· {row.confidence}</span>
                        </td>
                        <td className="py-2.5 ps-1.5 pe-5 font-mono tabular-nums text-slate-400 text-end whitespace-nowrap" dir="ltr">
                          {row.packetLength} B
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-4 space-y-5">
          <div className="ps-panel p-5">
            <div className="flex items-center justify-between mb-3">
              <h3 className="ps-section-title">{t('sensorStatusTitle')}</h3>
              <button type="button" onClick={() => onNavigate('sensors')} className="text-xs font-medium text-sky-400 hover:text-sky-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer">
                {t('sensorAllLink')}
              </button>
            </div>
            {(data?.sensors || []).length === 0 ? (
              <p className="text-xs text-slate-500 py-4">{t('sensorNone')}</p>
            ) : (
              <div className="divide-y divide-[var(--ps-border-subtle)]">
                {data!.sensors.slice(0, 5).map((s) => (
                  <div key={s.id} className="flex items-center justify-between py-2.5 first:pt-1 last:pb-0 text-xs">
                    <div className="min-w-0">
                      <p className="font-medium text-slate-200 truncate">{s.name}</p>
                      <p className="text-slate-500 truncate mt-0.5">
                        {s.activeInterface || t('sensorAwaitingIfc')} ·{' '}
                        <span dir="ltr">{s.lastHeartbeatAt ? formatRelativeTime(s.lastHeartbeatAt) : t('commonNever')}</span>
                      </p>
                    </div>
                    <span
                      className={`font-mono text-xs font-medium shrink-0 ms-2 ${
                        s.status === 'online'
                          ? 'text-emerald-400'
                          : s.status === 'error'
                          ? 'text-red-400'
                          : s.status === 'warning'
                          ? 'text-amber-400'
                          : 'text-slate-400'
                      }`}
                    >
                      {statusLabel(s.status)}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="ps-panel p-5">
            <div className="flex items-center justify-between mb-3">
              <h3 className="ps-section-title">{t('alertsActiveTitle')}</h3>
              <button type="button" onClick={() => onNavigate('alerts')} className="text-xs font-medium text-sky-400 hover:text-sky-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer">
                {t('alertsCenterLink')}
              </button>
            </div>
            {(data?.openAlerts || []).length === 0 ? (
              <p className="text-xs text-slate-500 py-4">{t('alertsNoneOpen')}</p>
            ) : (
              <div className="divide-y divide-[var(--ps-border-subtle)]">
                {data!.openAlerts.slice(0, 4).map((a) => (
                  <div key={a.id} className="py-2.5 first:pt-1 last:pb-0 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className={a.severity === 'critical' ? 'text-red-400 font-medium' : 'text-amber-400 font-medium'}>
                        {severityLabel(a.severity)}
                      </span>
                      <span className="font-mono text-slate-500" dir="ltr">{formatRelativeTime(a.triggeredAt)}</span>
                    </div>
                    <p className="text-slate-200 font-medium mt-1">{a.title}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Top Endpoints */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-3">{t('topSrcIps')}</h3>
          <HorizontalDistributionList
            items={(data?.topSrcIps || []).map((ip) => ({
              name: stripCidr(ip.ip),
              count: ip.packets,
              secondary: formatBytes(ip.bytes),
            }))}
            accent="blue"
            onItemClick={onInspectIp}
          />
        </div>
        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-3">{t('topDstIps')}</h3>
          <HorizontalDistributionList
            items={(data?.topDstIps || []).map((ip) => ({
              name: stripCidr(ip.ip),
              count: ip.packets,
              secondary: formatBytes(ip.bytes),
            }))}
            accent="green"
            onItemClick={onInspectIp}
          />
        </div>
      </div>
    </div>
  );
}
