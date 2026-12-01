import React, { useEffect, useState } from 'react';
import { ArrowRightLeft, Globe, Lock, Network, Shield, X } from 'lucide-react';
import { apiClient, formatBytes, formatTimestamp, stripCidr } from '../lib/api';
import type { EndpointDossier } from '../types/packetscope';
import { useI18n } from '../i18n/I18nContext';

interface EndpointDrilldownDrawerProps {
  ip: string | null;
  onClose: () => void;
  onInspectIp: (nextIp: string) => void;
}

export function EndpointDrilldownDrawer({ ip, onClose, onInspectIp }: EndpointDrilldownDrawerProps) {
  const { t } = useI18n();
  const [dossier, setDossier] = useState<EndpointDossier | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!ip) {
      setDossier(null);
      setError(null);
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError(null);
    void apiClient
      .request<EndpointDossier>(`/api/investigate/endpoint?ip=${encodeURIComponent(stripCidr(ip))}`)
      .then((res) => {
        if (!cancelled) setDossier(res);
      })
      .catch((err: any) => {
        if (!cancelled) setError(err?.message || 'Failed to inspect endpoint');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [ip]);

  useEffect(() => {
    if (!ip) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [ip, onClose]);

  if (!ip) return null;

  const cleanIp = stripCidr(ip);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true"
      aria-label={`${t('drawerTitle')} ${cleanIp}`}
      data-testid="endpoint-drilldown-drawer"
    >
      <div
        className="fixed inset-0 bg-black/75 backdrop-blur-xs"
        onClick={onClose}
        aria-hidden="true"
      />

      <aside className="relative w-full max-w-2xl bg-[var(--ps-bg-rail)] border-s border-[var(--ps-border-strong)] h-full flex flex-col shadow-[0_0_60px_rgba(2,6,23,0.85)] overflow-hidden">
        {/* Sticky Glass Header */}
        <div className="px-5 py-4 border-b border-[var(--ps-border-subtle)] flex items-center justify-between gap-3 bg-[#080d18]/95 backdrop-blur-md">
          <div className="min-w-0">
            <div className="flex items-center gap-2.5">
              <div className="w-7 h-7 rounded-lg bg-blue-500/15 border border-blue-400/30 flex items-center justify-center text-blue-400 shrink-0">
                <Network className="w-3.5 h-3.5" />
              </div>
              <h2 className="font-display text-base font-semibold text-white font-mono truncate" dir="ltr">
                {cleanIp}
              </h2>
              {dossier && (
                <span className="text-xs font-medium text-slate-400 whitespace-nowrap">
                  ·{' '}
                  <span className={dossier.isPublic ? 'text-emerald-400' : 'text-sky-300'}>
                    {dossier.isPublic ? t('ipIntelPublicScope') : t('ipIntelPrivateScope')}
                  </span>
                </span>
              )}
            </div>
            <p className="text-[11px] text-slate-400 mt-1">{t('drawerSubtitle')}</p>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label={t('commonDismiss')}
            data-testid="drawer-close-btn"
            className="ps-btn-icon shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto p-5 space-y-5">
          {loading ? (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                {[0, 1, 2, 3].map((i) => (
                  <div key={i} className="ps-skeleton h-20" />
                ))}
              </div>
              <div className="ps-skeleton h-40" />
            </div>
          ) : error ? (
            <div className="ps-panel p-4 border-red-500/40 text-xs text-red-400">{error}</div>
          ) : dossier ? (
            <>
              {/* Summary KPIs */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="ps-kpi-card p-3.5">
                  <p className="ps-kpi-label">{t('trafficPacketsCol')}</p>
                  <p className="font-mono tabular-nums text-lg font-semibold text-white mt-1" dir="ltr">
                    {dossier.totals.packets.toLocaleString()}
                  </p>
                  <p className="text-[11px] text-slate-400 font-mono mt-0.5" dir="ltr">
                    {dossier.totals.outboundPackets} out · {dossier.totals.inboundPackets} in
                  </p>
                </div>
                <div className="ps-kpi-card p-3.5">
                  <p className="ps-kpi-label">{t('trafficBytesCol')}</p>
                  <p className="font-mono tabular-nums text-lg font-semibold text-blue-400 mt-1" dir="ltr">
                    {formatBytes(dossier.totals.bytes)}
                  </p>
                  <p className="text-[11px] text-slate-400 mt-0.5">{t('drawerHeaderMetaOnly')}</p>
                </div>
                <div className="ps-kpi-card p-3.5">
                  <p className="ps-kpi-label">{t('invColUniquePeers')}</p>
                  <p className="font-mono tabular-nums text-lg font-semibold text-emerald-400 mt-1" dir="ltr">
                    {dossier.totals.uniquePeers.toLocaleString()}
                  </p>
                  <p className="text-[11px] text-slate-400 mt-0.5">{t('drawerDirectPeers')}</p>
                </div>
                <div className="ps-kpi-card p-3.5">
                  <p className="ps-kpi-label">{t('trafficLastSeen')}</p>
                  <p className="font-mono tabular-nums text-xs font-semibold text-slate-200 mt-1.5" dir="ltr">
                    {dossier.totals.lastSeenAt ? formatTimestamp(dossier.totals.lastSeenAt) : t('commonNever')}
                  </p>
                  <p className="text-[11px] text-slate-500 font-mono mt-0.5 truncate" dir="ltr">
                    {dossier.totals.firstSeenAt ? `${t('drawerFirstSeen')}: ${dossier.totals.firstSeenAt.slice(11, 19)}` : '—'}
                  </p>
                </div>
              </div>

              {/* Public IP Intelligence */}
              {dossier.isPublic && (
                <div className="ps-panel p-4 space-y-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--ps-border-subtle)]">
                    <h3 className="ps-section-title flex items-center gap-2 text-xs">
                      <Globe className="w-3.5 h-3.5 text-emerald-400" />
                      <span>{t('drawerGeoAsnTitle')}</span>
                    </h3>
                    {dossier.intel?.providerSource && (
                      <span className="font-mono text-[11px] text-emerald-400" dir="ltr">
                        {dossier.intel.providerSource}
                      </span>
                    )}
                  </div>

                  {dossier.intel ? (
                    <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-1">
                      <div>
                        <p className="text-[11px] text-slate-400">ASN</p>
                        <p className="font-mono text-slate-200 mt-0.5" dir="ltr">{dossier.intel.asn || '—'}</p>
                      </div>
                      <div>
                        <p className="text-[11px] text-slate-400">ISP / {t('mapOrgLabel')}</p>
                        <p className="text-slate-200 mt-0.5 truncate" title={dossier.intel.orgName || dossier.intel.isp || ''}>
                          {dossier.intel.orgName || dossier.intel.isp || '—'}
                        </p>
                      </div>
                      <div>
                        <p className="text-[11px] text-slate-400">{t('ipIntelApproxRegion')}</p>
                        <p className="text-slate-200 mt-0.5">
                          {[dossier.intel.city, dossier.intel.region, dossier.intel.countryName]
                            .filter(Boolean)
                            .join(', ') || t('commonUnknown')}
                        </p>
                      </div>
                      <div>
                        <p className="text-[11px] text-slate-400">{t('mapCoordsLabel')}</p>
                        <p className="font-mono tabular-nums text-slate-300 mt-0.5" dir="ltr">
                          {typeof dossier.intel.latitude === 'number' && typeof dossier.intel.longitude === 'number'
                            ? `${dossier.intel.latitude.toFixed(4)}, ${dossier.intel.longitude.toFixed(4)}`
                            : '—'}
                        </p>
                      </div>
                    </div>
                  ) : (
                    <p className="text-slate-400">{t('ipIntelPending')}</p>
                  )}
                </div>
              )}

              {/* Protocols & Applications */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="ps-panel p-4 space-y-2.5">
                  <h3 className="ps-section-title flex items-center gap-2 text-xs">
                    <Shield className="w-3.5 h-3.5 text-blue-400" />
                    <span>{t('drawerTopProtocols')}</span>
                  </h3>
                  {dossier.topProtocols.length === 0 ? (
                    <p className="text-xs text-slate-500">{t('commonNoData')}</p>
                  ) : (
                    <div className="divide-y divide-[var(--ps-border-subtle)] text-xs">
                      {dossier.topProtocols.map((p) => (
                        <div key={p.protocol} className="py-2 flex items-center justify-between gap-2">
                          <span className="font-mono font-medium text-blue-400" dir="ltr">{p.protocol}</span>
                          <span className="font-mono tabular-nums text-slate-300" dir="ltr">
                            {p.packets} · {formatBytes(p.bytes)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="ps-panel p-4 space-y-2.5">
                  <h3 className="ps-section-title flex items-center gap-2 text-xs">
                    <ArrowRightLeft className="w-3.5 h-3.5 text-emerald-400" />
                    <span>{t('drawerTopApps')}</span>
                  </h3>
                  {dossier.topApps.length === 0 ? (
                    <p className="text-xs text-slate-500">{t('commonNoData')}</p>
                  ) : (
                    <div className="divide-y divide-[var(--ps-border-subtle)] text-xs">
                      {dossier.topApps.map((a) => (
                        <div key={a.appLabel} className="py-2 flex items-center justify-between gap-2">
                          <span className="text-slate-200 truncate">{a.appLabel}</span>
                          <span className="font-mono tabular-nums text-slate-400 shrink-0" dir="ltr">
                            {a.packets} {t('commonPacketsUnit')}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* TLS Fingerprints observed for this IP */}
              {dossier.tlsFingerprints.length > 0 && (
                <div className="ps-panel p-4 space-y-2.5">
                  <h3 className="ps-section-title flex items-center gap-2 text-xs">
                    <Lock className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{t('tlsIntelTitle')}</span>
                  </h3>
                  <div className="overflow-x-auto">
                    <table className="w-full text-start text-[11px] border-collapse">
                      <thead>
                        <tr className="ps-table-head">
                          <th className="py-2 pe-2 font-medium text-start">JA4 / JA3</th>
                          <th className="py-2 px-2 font-medium text-start">ALPN</th>
                          <th className="py-2 px-2 font-medium text-start">{t('tlsCipherCol')}</th>
                          <th className="py-2 ps-2 font-medium text-end">{t('trafficPacketsCol')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--ps-border-subtle)] font-mono" dir="ltr">
                        {dossier.tlsFingerprints.map((fp, idx) => (
                          <tr key={idx} className="ps-tr">
                            <td className="py-2 pe-2 text-cyan-300 max-w-[190px] truncate" title={fp.ja4 || fp.ja3 || ''}>
                              {fp.ja4 || fp.ja3 || '—'}
                            </td>
                            <td className="py-2 px-2 text-slate-300">{fp.alpn || '—'}</td>
                            <td className="py-2 px-2 text-slate-400 max-w-[140px] truncate">{fp.cipherSuite || '—'}</td>
                            <td className="py-2 ps-2 text-end tabular-nums text-slate-200">{fp.packets}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* Connected Peers (clickable to pivot) */}
              <div className="ps-panel p-4 space-y-2.5">
                <h3 className="ps-section-title text-xs">{t('drawerPeersTitle')}</h3>
                {dossier.peers.length === 0 ? (
                  <p className="text-xs text-slate-500">{t('commonNoData')}</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-start text-xs border-collapse">
                      <thead>
                        <tr className="ps-table-head">
                          <th className="py-2 pe-2 font-medium text-start">{t('ipIntelIpCol')}</th>
                          <th className="py-2 px-2 font-medium text-start">{t('colProtocol')}</th>
                          <th className="py-2 px-2 font-medium text-end">{t('trafficPacketsCol')}</th>
                          <th className="py-2 ps-2 font-medium text-end">{t('trafficBytesCol')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                        {dossier.peers.map((peer) => {
                          const peerIp = stripCidr(peer.ip);
                          return (
                            <tr key={peer.ip} className="ps-tr">
                              <td className="py-2 pe-2 font-mono" dir="ltr">
                                <button
                                  type="button"
                                  onClick={() => onInspectIp(peerIp)}
                                  className="text-sky-400 hover:text-sky-300 hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 rounded cursor-pointer"
                                >
                                  {peerIp}
                                </button>
                              </td>
                              <td className="py-2 px-2 font-mono text-slate-400 max-w-[150px] truncate" dir="ltr">
                                {peer.protocols}
                              </td>
                              <td className="py-2 px-2 font-mono tabular-nums text-end text-slate-200" dir="ltr">
                                {peer.packets}
                              </td>
                              <td className="py-2 ps-2 font-mono tabular-nums text-end text-slate-400" dir="ltr">
                                {formatBytes(peer.bytes)}
                              </td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Recent Packet Timeline */}
              <div className="ps-panel p-4 space-y-2.5">
                <h3 className="ps-section-title text-xs">{t('drawerRecentTimeline')}</h3>
                {dossier.recentPackets.length === 0 ? (
                  <p className="text-xs text-slate-500">{t('commonNoData')}</p>
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-start text-[11px] border-collapse">
                      <thead>
                        <tr className="ps-table-head">
                          <th className="py-2 pe-2 font-medium text-start">{t('colTime')}</th>
                          <th className="py-2 px-2 font-medium text-start">{t('protoEndpointsCol')}</th>
                          <th className="py-2 px-2 font-medium text-start">{t('colProtocol')}</th>
                          <th className="py-2 ps-2 font-medium text-start">{t('colApplication')}</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                        {dossier.recentPackets.map((ev) => (
                          <tr key={ev.id} className="ps-tr">
                            <td className="py-2 pe-2 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">
                              {formatTimestamp(ev.observedAt)}
                            </td>
                            <td className="py-2 px-2 font-mono tabular-nums text-slate-300 whitespace-nowrap" dir="ltr">
                              {stripCidr(ev.srcIp)}:{ev.srcPort ?? 0} → {stripCidr(ev.dstIp)}:{ev.dstPort ?? 0}
                            </td>
                            <td className="py-2 px-2 font-mono text-blue-400" dir="ltr">{ev.protocol}</td>
                            <td className="py-2 ps-2 text-slate-200 max-w-[140px] truncate">{ev.appLabel}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          ) : null}
        </div>
      </aside>
    </div>
  );
}
