import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw, Search } from 'lucide-react';
import { apiClient, formatTimestamp, stripCidr } from '../lib/api';
import { WorldMap } from '../components/WorldMap';
import { TopologyGraphPanel } from '../components/TopologyGraphPanel';
import type { GeoMarkerItem, SensorRecord } from '../types/packetscope';
import { useI18n } from '../i18n/I18nContext';

export function NetworkGeographyView({
  refreshSignal,
  onInspectIp,
}: {
  refreshSignal: number;
  onInspectIp?: (ip: string) => void;
}) {
  const { t } = useI18n();
  const [markers, setMarkers] = useState<GeoMarkerItem[]>([]);
  const [sensors, setSensors] = useState<SensorRecord[]>([]);
  const [sensorId, setSensorId] = useState('');
  const [startDate, setStartDate] = useState('');
  const [endDate, setEndDate] = useState('');
  const [stats, setStats] = useState<{ totalPublicEndpoints: number; locatedEndpoints: number; rateLimit?: any }>({
    totalPublicEndpoints: 0,
    locatedEndpoints: 0,
  });
  const [loading, setLoading] = useState(false);

  const loadGeo = useCallback(
    async (forceRefresh = false) => {
      setLoading(true);
      try {
        const params = new URLSearchParams();
        if (forceRefresh) params.set('refresh', '1');
        if (sensorId) params.set('sensorId', sensorId);
        if (startDate) params.set('startDate', new Date(startDate).toISOString());
        if (endDate) params.set('endDate', new Date(endDate).toISOString());

        const [geoRes, sensorRes] = await Promise.all([
          apiClient.request(`/api/geography?${params.toString()}`),
          apiClient.request('/api/sensors'),
        ]);
        setMarkers(geoRes.markers || []);
        setStats({
          totalPublicEndpoints: geoRes.totalPublicEndpoints || 0,
          locatedEndpoints: geoRes.locatedEndpoints || 0,
          rateLimit: geoRes.rateLimit,
        });
        setSensors(sensorRes.items || []);
      } finally {
        setLoading(false);
      }
    },
    [sensorId, startDate, endDate]
  );

  useEffect(() => {
    void loadGeo(false);
  }, [loadGeo, refreshSignal]);

  return (
    <div className="space-y-5">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('geoTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('geoStatsLine', { located: stats.locatedEndpoints, total: stats.totalPublicEndpoints })}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadGeo(true)}
          disabled={loading}
          className="ps-btn-secondary"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>{loading ? t('geoRefreshingBtn') : t('geoRefreshBtn')}</span>
        </button>
      </div>

      <div className="ps-panel p-4 flex flex-wrap items-center gap-3 text-xs">
        <select
          aria-label={t('colSensor')}
          value={sensorId}
          onChange={(e) => setSensorId(e.target.value)}
          className="ps-select px-3 py-1.5"
        >
          <option value="">{t('commonAllSensors')}</option>
          {sensors.map((s) => (
            <option key={s.id} value={s.id}>{s.name}</option>
          ))}
        </select>

        <div className="flex items-center gap-2 text-slate-400">
          <label htmlFor="geo-start">{t('commonFrom')}</label>
          <input
            id="geo-start"
            type="datetime-local"
            dir="ltr"
            value={startDate}
            onChange={(e) => setStartDate(e.target.value)}
            className="ps-input px-2.5 py-1.5 font-mono"
          />
        </div>
        <div className="flex items-center gap-2 text-slate-400">
          <label htmlFor="geo-end">{t('commonTo')}</label>
          <input
            id="geo-end"
            type="datetime-local"
            dir="ltr"
            value={endDate}
            onChange={(e) => setEndDate(e.target.value)}
            className="ps-input px-2.5 py-1.5 font-mono"
          />
        </div>

        {stats.rateLimit && (
          <span className="ms-auto font-mono text-slate-400">
            {t('geoQuotaLine', {
              remaining: stats.rateLimit.remaining,
              limit: stats.rateLimit.limitPerMinute,
            })}
          </span>
        )}
      </div>

      <WorldMap markers={markers} onInspectIp={onInspectIp} />
      <TopologyGraphPanel
        sensorId={sensorId || undefined}
        refreshSignal={refreshSignal}
        onInspectIp={(ip) => onInspectIp?.(ip)}
      />
    </div>
  );
}

export function IpIntelligenceView({
  refreshSignal,
  onInspectIp,
}: {
  refreshSignal: number;
  onInspectIp?: (ip: string) => void;
}) {
  const { t } = useI18n();
  const [items, setItems] = useState<any[]>([]);
  const [lookupIp, setLookupIp] = useState('');
  const [lookupResult, setLookupResult] = useState<any>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const loadList = useCallback(async () => {
    const res = await apiClient.request('/api/ip-intelligence');
    setItems(res.items || []);
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList, refreshSignal]);

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    setLookupError(null);
    setLoading(true);
    try {
      const res = await apiClient.request('/api/ip-intelligence/lookup', {
        method: 'POST',
        body: JSON.stringify({ ip: lookupIp }),
      });
      setLookupResult(res.intel);
      await loadList();
    } catch (err: any) {
      setLookupError(err.message || 'Lookup failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('ipIntelTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('ipIntelSubtitle')}
          </p>
        </div>
      </div>

      <form onSubmit={handleLookup} className="ps-panel p-4 flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <label htmlFor="ip-lookup-input" className="sr-only">{t('ipIntelIpCol')}</label>
          <Search className="w-3.5 h-3.5 text-slate-400 absolute start-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            id="ip-lookup-input"
            type="text"
            dir="ltr"
            required
            value={lookupIp}
            onChange={(e) => setLookupIp(e.target.value)}
            placeholder={t('ipIntelPlaceholder')}
            className="ps-input w-full ps-8 pe-3 py-2 font-mono"
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          className="ps-btn-primary px-4 py-2"
        >
          {loading ? t('ipIntelResolvingBtn') : t('ipIntelResolveBtn')}
        </button>
        {lookupError && <p className="w-full text-xs text-red-400">{lookupError}</p>}
      </form>

      {lookupResult && (
        <div className="ps-panel p-4 text-xs grid grid-cols-2 md:grid-cols-6 gap-4">
          <div>
            <p className="text-slate-400">{t('ipIntelIpCol')}</p>
            {onInspectIp ? (
              <button
                type="button"
                onClick={() => onInspectIp(stripCidr(lookupResult.ip))}
                className="font-mono font-semibold text-blue-300 hover:text-blue-200 hover:underline mt-0.5 text-start"
                dir="ltr"
              >
                {stripCidr(lookupResult.ip)}
              </button>
            ) : (
              <p className="font-mono font-semibold text-white mt-0.5" dir="ltr">{stripCidr(lookupResult.ip)}</p>
            )}
          </div>
          <div>
            <p className="text-slate-400">{t('ipIntelScopeCol')}</p>
            <p className="text-slate-200 mt-0.5">{lookupResult.isPublic ? t('ipIntelPublicScope') : t('ipIntelPrivateScope')}</p>
          </div>
          <div>
            <p className="text-slate-400">ASN / ISP</p>
            <p className="font-mono text-slate-200 mt-0.5" dir="ltr">{lookupResult.asn || '—'} · {lookupResult.isp || '—'}</p>
          </div>
          <div>
            <p className="text-slate-400">{t('ipIntelApproxRegion')}</p>
            <p className="text-slate-200 mt-0.5">
              {[lookupResult.city, lookupResult.region, lookupResult.countryName].filter(Boolean).join(', ') || t('commonUnknown')}
            </p>
          </div>
          <div>
            <p className="text-slate-400">{t('mapCoordsLabel')}</p>
            <p className="font-mono tabular-nums text-slate-200 mt-0.5" dir="ltr">
              {typeof lookupResult.latitude === 'number' && typeof lookupResult.longitude === 'number'
                ? `${lookupResult.latitude.toFixed(4)}, ${lookupResult.longitude.toFixed(4)}`
                : '—'}
            </p>
          </div>
          <div>
            <p className="text-slate-400">{t('ipIntelSource')}</p>
            <p className="font-mono text-emerald-400 mt-0.5" dir="ltr">{lookupResult.providerSource}</p>
          </div>
        </div>
      )}

      <div className="ps-panel p-5 overflow-x-auto">
        <h3 className="ps-section-title mb-3">{t('ipIntelObservedTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-3 font-medium text-start">{t('ipIntelIpCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('ipIntelScopeCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">ASN</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('ipIntelIspOrgCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('ipIntelApproxLocCol')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('mapCoordsLabel')}</th>
              <th className="py-2.5 px-3 font-medium text-end">{t('ipIntelActivityCol')}</th>
              <th className="py-2.5 ps-3 font-medium text-start">{t('stunLastObservedCol')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {items.length === 0 ? (
              <tr><td colSpan={8} className="py-8 text-center text-slate-500">{t('ipIntelNoEndpoints')}</td></tr>
            ) : (
              items.map((item) => (
                <tr key={item.ip} className="ps-tr">
                  <td className="py-2.5 pe-3 font-mono text-white" dir="ltr">
                    {onInspectIp ? (
                      <button
                        type="button"
                        onClick={() => onInspectIp(stripCidr(item.ip))}
                        className="text-blue-300 hover:text-blue-200 hover:underline rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
                      >
                        {stripCidr(item.ip)}
                      </button>
                    ) : (
                      stripCidr(item.ip)
                    )}
                  </td>
                  <td className="py-2.5 px-3 font-mono">
                    <span className={item.isPublic ? 'text-emerald-400' : 'text-slate-400'}>
                      {item.isPublic ? t('ipIntelPublicShort') : t('ipIntelPrivateShort')}
                    </span>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-300" dir="ltr">{item.asn || '—'}</td>
                  <td className="py-2.5 px-3 text-slate-300">{item.orgName || item.isp || '—'}</td>
                  <td className="py-2.5 px-3 text-slate-300">
                    {item.isPublic
                      ? [item.city, item.region, item.countryName].filter(Boolean).join(', ') || t('ipIntelPending')
                      : t('ipIntelExcludedPrivate')}
                  </td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">
                    {item.isPublic && typeof item.latitude === 'number' && typeof item.longitude === 'number'
                      ? `${item.latitude.toFixed(4)}, ${item.longitude.toFixed(4)}`
                      : '—'}
                  </td>
                  <td className="py-2.5 px-3 font-mono tabular-nums text-end text-slate-200" dir="ltr">{item.activityCount}</td>
                  <td className="py-2.5 ps-3 font-mono tabular-nums text-slate-400" dir="ltr">{formatTimestamp(item.lastObservedAt)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
