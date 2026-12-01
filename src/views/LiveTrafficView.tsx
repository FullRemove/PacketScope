import React, { useCallback, useEffect, useState } from 'react';
import { Download, Search, ArrowUpDown } from 'lucide-react';
import { apiClient, formatBytes, formatTimestamp, stripCidr } from '../lib/api';
import { formatFlowSummariesCsv, formatTrafficFeedCsv } from '../intelligence/csvExport';
import type { SensorRecord, TrafficEventItem } from '../types/packetscope';
import { useI18n } from '../i18n/I18nContext';

export function LiveTrafficView({
  refreshSignal,
  onInspectIp,
}: {
  refreshSignal: number;
  onInspectIp?: (ip: string) => void;
}) {
  const { t } = useI18n();
  const [tab, setTab] = useState<'packets' | 'flows'>('packets');
  const [items, setItems] = useState<TrafficEventItem[]>([]);
  const [flows, setFlows] = useState<any[]>([]);
  const [sensors, setSensors] = useState<SensorRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);

  const [search, setSearch] = useState('');
  const [protocol, setProtocol] = useState('');
  const [application, setApplication] = useState('');
  const [sensorId, setSensorId] = useState('');
  const [srcIp, setSrcIp] = useState('');
  const [dstIp, setDstIp] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [sortBy, setSortBy] = useState('observedAt');
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');

  const loadSensors = useCallback(async () => {
    try {
      const res = await apiClient.request<{ items: SensorRecord[] }>('/api/sensors');
      setSensors(res.items || []);
    } catch {
      // ignore
    }
  }, []);

  const loadTraffic = useCallback(async () => {
    setLoading(true);
    try {
      if (tab === 'packets') {
        const params = new URLSearchParams({
          page: String(page),
          pageSize: '25',
          sortBy,
          sortDir,
        });
        if (search.trim()) params.set('search', search.trim());
        if (protocol) params.set('protocol', protocol);
        if (application.trim()) params.set('application', application.trim());
        if (sensorId) params.set('sensorId', sensorId);
        if (srcIp.trim()) params.set('srcIp', srcIp.trim());
        if (dstIp.trim()) params.set('dstIp', dstIp.trim());
        if (startDate) params.set('startDate', new Date(startDate).toISOString());
        if (endDate) params.set('endDate', new Date(endDate).toISOString());

        const res = await apiClient.request<any>(`/api/traffic?${params.toString()}`);
        setItems(res.items || []);
        setTotal(res.total || 0);
        setTotalPages(res.totalPages || 1);
      } else {
        const res = await apiClient.request<any>('/api/traffic/flows');
        setFlows(res.items || []);
      }
    } finally {
      setLoading(false);
    }
  }, [tab, page, sortBy, sortDir, search, protocol, application, sensorId, srcIp, dstIp, startDate, endDate]);

  useEffect(() => {
    void loadSensors();
  }, [loadSensors]);

  useEffect(() => {
    void loadTraffic();
  }, [loadTraffic, refreshSignal]);

  const handleSort = (col: string) => {
    if (sortBy === col) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortBy(col);
      setSortDir('desc');
    }
  };

  const handleExportCsv = () => {
    const csvContent =
      tab === 'packets'
        ? formatTrafficFeedCsv(items, 25)
        : formatFlowSummariesCsv(flows, 25);
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = tab === 'packets' ? 'packetscope-traffic-feed.csv' : 'packetscope-flow-feed.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('trafficTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('trafficSubtitle')}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="ps-segmented">
            <button
              type="button"
              onClick={() => setTab('packets')}
              className={`ps-segmented-btn px-3 py-1.5 ${
                tab === 'packets' ? 'ps-segmented-btn-solid' : ''
              }`}
            >
              {t('trafficTabPackets')}
            </button>
            <button
              type="button"
              onClick={() => setTab('flows')}
              className={`ps-segmented-btn px-3 py-1.5 ${
                tab === 'flows' ? 'ps-segmented-btn-solid' : ''
              }`}
            >
              {t('trafficTabFlows')}
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportCsv}
            data-testid="live-traffic-export-csv-btn"
            className="ps-btn-secondary"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{t('trafficExportFeedCsv')}</span>
          </button>
        </div>
      </div>

      {tab === 'packets' && (
        <div className="ps-panel p-4 space-y-3">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-3">
          <div className="xl:col-span-2 relative">
            <label htmlFor="traffic-search" className="sr-only">{t('trafficSearchPlaceholder')}</label>
            <Search className="w-3.5 h-3.5 text-slate-400 absolute start-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              id="traffic-search"
              type="text"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder={t('trafficSearchPlaceholder')}
              className="ps-input w-full ps-8 pe-3 py-2"
            />
          </div>

          <div>
            <label htmlFor="traffic-proto" className="sr-only">{t('colProtocol')}</label>
            <select
              id="traffic-proto"
              value={protocol}
              onChange={(e) => {
                setProtocol(e.target.value);
                setPage(1);
              }}
              className="ps-select w-full px-3 py-2"
            >
              <option value="">{t('trafficAllProtocols')}</option>
              {['TCP', 'UDP', 'DNS', 'TLS', 'QUIC', 'HTTP', 'STUN', 'TURN', 'DTLS', 'mDNS', 'SSDP', 'DHCP', 'ICMP'].map((p) => (
                <option key={p} value={p}>{p}</option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="traffic-sensor" className="sr-only">{t('colSensor')}</label>
            <select
              id="traffic-sensor"
              value={sensorId}
              onChange={(e) => {
                setSensorId(e.target.value);
                setPage(1);
              }}
              className="ps-select w-full px-3 py-2"
            >
              <option value="">{t('commonAllSensors')}</option>
              {sensors.map((s) => (
                <option key={s.id} value={s.id}>{s.name}</option>
              ))}
            </select>
          </div>

          <div>
            <label htmlFor="traffic-src" className="sr-only">{t('colSource')}</label>
            <input
              id="traffic-src"
              type="text"
              dir="ltr"
              value={srcIp}
              onChange={(e) => {
                setSrcIp(e.target.value);
                setPage(1);
              }}
              placeholder={t('trafficSrcPlaceholder')}
              className="ps-input w-full px-3 py-2 font-mono"
            />
          </div>

          <div>
            <label htmlFor="traffic-dst" className="sr-only">{t('colDestination')}</label>
            <input
              id="traffic-dst"
              type="text"
              dir="ltr"
              value={dstIp}
              onChange={(e) => {
                setDstIp(e.target.value);
                setPage(1);
              }}
              placeholder={t('trafficDstPlaceholder')}
              className="ps-input w-full px-3 py-2 font-mono"
            />
          </div>

          <div>
            <label htmlFor="traffic-app" className="sr-only">{t('colApplication')}</label>
            <input
              id="traffic-app"
              type="text"
              value={application}
              onChange={(e) => {
                setApplication(e.target.value);
                setPage(1);
              }}
              placeholder={t('trafficAppPlaceholder')}
              className="ps-input w-full px-3 py-2"
            />
          </div>

          </div>
          <div className="flex flex-wrap items-center gap-3 pt-3 border-t border-[var(--ps-border-subtle)]">
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <label htmlFor="traffic-start">{t('commonFrom')}</label>
              <input
                id="traffic-start"
                type="datetime-local"
                dir="ltr"
                value={startDate}
                onChange={(e) => {
                  setStartDate(e.target.value);
                  setPage(1);
                }}
                className="ps-input px-2.5 py-1.5 font-mono"
              />
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <label htmlFor="traffic-end">{t('commonTo')}</label>
              <input
                id="traffic-end"
                type="datetime-local"
                dir="ltr"
                value={endDate}
                onChange={(e) => {
                  setEndDate(e.target.value);
                  setPage(1);
                }}
                className="ps-input px-2.5 py-1.5 font-mono"
              />
            </div>
            {(search || protocol || application || sensorId || srcIp || dstIp || startDate || endDate) && (
              <button
                type="button"
                onClick={() => {
                  setSearch('');
                  setProtocol('');
                  setApplication('');
                  setSensorId('');
                  setSrcIp('');
                  setDstIp('');
                  setStartDate('');
                  setEndDate('');
                  setPage(1);
                }}
                className="text-xs font-medium text-sky-400 hover:text-sky-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
              >
                {t('trafficClearFilters')}
              </button>
            )}
          </div>
        </div>
      )}

      <div className="ps-panel overflow-hidden">
        {tab === 'packets' ? (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-start text-xs border-collapse">
                <thead>
                  <tr className="ps-table-head">
                    <th className="py-2.5 ps-3 pe-2 font-medium text-start">
                      <button type="button" onClick={() => handleSort('observedAt')} className="inline-flex items-center gap-1 hover:text-white rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400">
                        {t('colTimestamp')} <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-2.5 px-2 font-medium text-start">{t('colSensor')}</th>
                    <th className="py-2.5 px-2 font-medium text-start">{t('colSource')}</th>
                    <th className="py-2.5 px-2 font-medium text-start">{t('colDestination')}</th>
                    <th className="py-2.5 px-1.5 font-medium text-start">{t('colTransport')}</th>
                    <th className="py-2.5 px-2 font-medium text-start">
                      <button type="button" onClick={() => handleSort('protocol')} className="inline-flex items-center gap-1 hover:text-white rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400">
                        {t('colProtocol')} <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-2.5 px-2 font-medium text-start">
                      <button type="button" onClick={() => handleSort('appLabel')} className="inline-flex items-center gap-1 hover:text-white rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400">
                        {t('colApplication')} <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-2.5 px-2 font-medium text-start">{t('colHostnameSni')}</th>
                    <th className="py-2.5 px-2 font-medium text-end">
                      <button type="button" onClick={() => handleSort('packetLength')} className="inline-flex items-center gap-1 hover:text-white ms-auto rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400">
                        {t('colSize')} <ArrowUpDown className="w-3 h-3" />
                      </button>
                    </th>
                    <th className="py-2.5 ps-2 pe-3 font-medium text-start">{t('colConfidence')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                  {loading && items.length === 0 ? (
                    <tr>
                      <td colSpan={10} className="py-10 text-center text-slate-400">{t('trafficLoading')}</td>
                    </tr>
                  ) : items.length === 0 ? (
                    <tr>
                      <td colSpan={10} className="py-10 text-center text-slate-500">
                        {t('trafficNoMatch')}
                      </td>
                    </tr>
                  ) : (
                    items.map((row) => (
                      <tr key={row.id} className="ps-tr">
                        <td className="py-2.5 ps-3 pe-2 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">
                          {formatTimestamp(row.observedAt)}
                        </td>
                        <td className="py-2.5 px-2 text-slate-300 max-w-[125px] truncate" title={row.sensorName}>{row.sensorName}</td>
                        <td className="py-2.5 px-2 font-mono tabular-nums text-slate-200 whitespace-nowrap" dir="ltr">
                          {onInspectIp ? (
                            <button
                              type="button"
                              onClick={() => onInspectIp(stripCidr(row.srcIp))}
                              className="text-blue-300 hover:text-blue-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
                            >
                              {stripCidr(row.srcIp)}
                            </button>
                          ) : (
                            stripCidr(row.srcIp)
                          )}
                          {row.srcPort ? `:${row.srcPort}` : ''}
                        </td>
                        <td className="py-2.5 px-2 font-mono tabular-nums text-slate-200 whitespace-nowrap" dir="ltr">
                          {onInspectIp ? (
                            <button
                              type="button"
                              onClick={() => onInspectIp(stripCidr(row.dstIp))}
                              className="text-emerald-300 hover:text-emerald-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                            >
                              {stripCidr(row.dstIp)}
                            </button>
                          ) : (
                            stripCidr(row.dstIp)
                          )}
                          {row.dstPort ? `:${row.dstPort}` : ''}
                        </td>
                        <td className="py-2.5 px-1.5 font-mono text-slate-400 whitespace-nowrap" dir="ltr">{row.transport}</td>
                        <td className="py-2.5 px-2 font-mono font-medium text-blue-400 whitespace-nowrap" dir="ltr">{row.protocol}</td>
                        <td className="py-2.5 px-2 text-slate-200 max-w-[120px] truncate" title={row.appLabel}>{row.appLabel}</td>
                        <td className="py-2.5 px-2 font-mono text-slate-400 max-w-[155px]" dir="ltr" title={row.hostname || ''}>
                          <div className="truncate">{row.hostname || '—'}</div>
                          {(row.tlsAlpn || row.tlsJa4 || row.tlsJa3) && (
                            <div className="text-[10px] text-cyan-400/90 truncate">
                              {[row.tlsAlpn, row.tlsJa4 || row.tlsJa3].filter(Boolean).join(' · ')}
                            </div>
                          )}
                        </td>
                        <td className="py-2.5 px-2 font-mono tabular-nums text-slate-300 text-end whitespace-nowrap" dir="ltr">
                          {row.packetLength} B
                        </td>
                        <td className="py-2.5 ps-2 pe-3 font-mono text-[11px] whitespace-nowrap" dir="ltr">
                          <span
                            className={
                              row.confidence === 'HIGH'
                                ? 'text-emerald-400'
                                : row.confidence === 'MEDIUM'
                                ? 'text-blue-400'
                                : row.confidence === 'LOW'
                                ? 'text-amber-400'
                                : 'text-slate-500'
                            }
                          >
                            {row.confidence}
                          </span>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-t border-[var(--ps-border-subtle)] text-xs text-slate-400 bg-[#090e1a]/75">
              <span className="font-mono tabular-nums">
                {t('trafficPagination', { total: total.toLocaleString(), page, totalPages })}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="ps-btn-ghost"
                >
                  {t('commonPrevious')}
                </button>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
                  className="ps-btn-ghost"
                >
                  {t('commonNext')}
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-3 px-4 font-medium text-start">{t('trafficLastSeen')}</th>
                  <th className="py-3 px-3 font-medium text-start">{t('colSensor')}</th>
                  <th className="py-3 px-3 font-medium text-start">{t('colSource')}</th>
                  <th className="py-3 px-3 font-medium text-start">{t('colDestination')}</th>
                  <th className="py-3 px-3 font-medium text-start">{t('colProtocol')}</th>
                  <th className="py-3 px-3 font-medium text-start">{t('colApplication')}</th>
                  <th className="py-3 px-3 font-medium text-end">{t('trafficPacketsCol')}</th>
                  <th className="py-3 px-4 font-medium text-end">{t('trafficBytesCol')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                {flows.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="py-10 text-center text-slate-500">{t('trafficNoFlows')}</td>
                  </tr>
                ) : (
                  flows.map((f) => (
                    <tr key={f.id} className="ps-tr">
                      <td className="py-2.5 px-4 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">
                        {formatTimestamp(f.lastSeenAt)}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{f.sensorName}</td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-200" dir="ltr">
                        {onInspectIp ? (
                          <button
                            type="button"
                            onClick={() => onInspectIp(stripCidr(f.srcIp))}
                            className="text-blue-300 hover:text-blue-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
                          >
                            {stripCidr(f.srcIp)}
                          </button>
                        ) : (
                          stripCidr(f.srcIp)
                        )}
                        :{f.srcPort ?? 0}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-200" dir="ltr">
                        {onInspectIp ? (
                          <button
                            type="button"
                            onClick={() => onInspectIp(stripCidr(f.dstIp))}
                            className="text-emerald-300 hover:text-emerald-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
                          >
                            {stripCidr(f.dstIp)}
                          </button>
                        ) : (
                          stripCidr(f.dstIp)
                        )}
                        :{f.dstPort ?? 0}
                      </td>
                      <td className="py-2.5 px-3 font-mono font-medium text-blue-400" dir="ltr">{f.protocol}</td>
                      <td className="py-2.5 px-3 text-slate-200">
                        {f.appLabel} <span className="text-slate-500" dir="ltr">· {f.confidence}</span>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-end text-slate-300" dir="ltr">{f.packetCount}</td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-end text-slate-300" dir="ltr">{formatBytes(f.byteCount)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
