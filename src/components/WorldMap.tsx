import React, { useMemo, useState } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import worldAtlas from 'world-atlas/countries-110m.json';
import type { GeoMarkerItem } from '../types/packetscope';
import { formatTimestamp, stripCidr } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';

interface EndpointCluster {
  key: string;
  latitude: number;
  longitude: number;
  countryName: string | null;
  region: string | null;
  city: string | null;
  totalActivity: number;
  endpoints: GeoMarkerItem[];
}

export function WorldMap({
  markers,
  onInspectIp,
}: {
  markers: GeoMarkerItem[];
  onInspectIp?: (ip: string) => void;
}) {
  const { t } = useI18n();
  const [selectedCluster, setSelectedCluster] = useState<EndpointCluster | null>(null);
  const [zoom, setZoom] = useState(1);

  const countries = useMemo(() => {
    const topo = worldAtlas as any;
    const fc = feature(topo, topo.objects.countries) as any;
    return fc.features as any[];
  }, []);

  const width = 920;
  const height = 440;

  const projection = useMemo(() => {
    return geoNaturalEarth1().scale(168 * zoom).translate([width / 2, height / 2 + 18]);
  }, [zoom]);

  const pathGen = useMemo(() => geoPath(projection), [projection]);

  const clusters = useMemo<EndpointCluster[]>(() => {
    const map = new Map<string, EndpointCluster>();
    for (const m of markers) {
      if (typeof m.latitude !== 'number' || typeof m.longitude !== 'number') continue;
      const latKey = m.latitude.toFixed(1);
      const lonKey = m.longitude.toFixed(1);
      const key = `${latKey},${lonKey}`;
      const existing = map.get(key);
      if (existing) {
        existing.totalActivity += m.activityCount;
        existing.endpoints.push(m);
      } else {
        map.set(key, {
          key,
          latitude: m.latitude,
          longitude: m.longitude,
          countryName: m.countryName,
          region: m.region || null,
          city: m.city,
          totalActivity: m.activityCount,
          endpoints: [m],
        });
      }
    }
    return Array.from(map.values());
  }, [markers]);

  return (
    <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
      <div className="xl:col-span-8 ps-panel p-5 flex flex-col">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-3.5">
          <div>
            <h3 className="ps-section-title">{t('mapTitle')}</h3>
            <p className="text-xs text-slate-400 mt-0.5">
              {t('mapDisclaimer')}
            </p>
          </div>
          <div className="ps-segmented">
            <button
              type="button"
              onClick={() => setZoom((z) => Math.max(1, Number((z - 0.3).toFixed(2))))}
              className="ps-segmented-btn px-2.5 py-1"
            >
              {t('mapZoomOut')}
            </button>
            <button
              type="button"
              onClick={() => setZoom((z) => Math.min(2.5, Number((z + 0.3).toFixed(2))))}
              className="ps-segmented-btn px-2.5 py-1"
            >
              {t('mapZoomIn')}
            </button>
            {zoom !== 1 && (
              <button
                type="button"
                onClick={() => setZoom(1)}
                className="ps-segmented-btn px-2.5 py-1 text-blue-300"
              >
                {t('mapReset')}
              </button>
            )}
          </div>
        </div>

        <div className="ps-panel-muted relative overflow-hidden" dir="ltr">
          <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-auto block" role="img" aria-label={t('mapTitle')}>
            <rect width={width} height={height} fill="#060911" />
            <g>
              {countries.map((c, i) => (
                <path
                  key={c.id || i}
                  d={pathGen(c) || ''}
                  fill="#121d33"
                  stroke="rgba(148, 163, 184, 0.16)"
                  strokeWidth={0.6}
                />
              ))}
            </g>
            <g>
              {clusters.map((cluster) => {
                const coords = projection([cluster.longitude, cluster.latitude]);
                if (!coords) return null;
                const [cx, cy] = coords;
                const isSelected = selectedCluster?.key === cluster.key;
                const radius = cluster.endpoints.length > 1 ? Math.min(13, 6 + cluster.endpoints.length) : 5.5;
                return (
                  <g
                    key={cluster.key}
                    onClick={() => setSelectedCluster(cluster)}
                    className="cursor-pointer"
                    role="button"
                    tabIndex={0}
                    aria-label={`Inspect ${cluster.city || cluster.countryName || 'endpoint'} (${cluster.endpoints.length} endpoints)`}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') setSelectedCluster(cluster);
                    }}
                  >
                    <circle
                      cx={cx}
                      cy={cy}
                      r={radius + 4.5}
                      fill={isSelected ? 'rgba(56, 189, 248, 0.25)' : 'rgba(52, 211, 153, 0.18)'}
                    />
                    <circle
                      cx={cx}
                      cy={cy}
                      r={radius}
                      fill={isSelected ? '#38BDF8' : '#22C55E'}
                      stroke={isSelected ? '#FFFFFF' : '#060911'}
                      strokeWidth={isSelected ? 1.8 : 1.5}
                    />
                    {cluster.endpoints.length > 1 && (
                      <text
                        x={cx}
                        y={cy + 3}
                        textAnchor="middle"
                        className="fill-[#060911] text-[9px] font-mono font-semibold pointer-events-none"
                      >
                        {cluster.endpoints.length}
                      </text>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>

          {clusters.length === 0 && (
            <div className="absolute inset-0 flex items-center justify-center pointer-events-none px-4">
              <div className="px-4 py-2.5 rounded-lg bg-[#0d1525]/95 border border-[var(--ps-border-strong)] text-xs text-slate-300 text-center shadow-lg">
                {t('mapEmptyOverlay')}
              </div>
            </div>
          )}
        </div>
      </div>

      <div className="xl:col-span-4 ps-panel p-5 flex flex-col">
        <h3 className="ps-section-title mb-1">{t('mapInspectorTitle')}</h3>
        <p className="text-xs text-slate-400 mb-4">
          {t('mapInspectorDesc')}
        </p>

        {!selectedCluster ? (
          <div className="ps-empty-well flex-1 p-6">
            {clusters.length > 0
              ? t('mapClustersReady', { count: clusters.length })
              : t('mapWaiting')}
          </div>
        ) : (
          <div className="space-y-3 overflow-y-auto max-h-[380px] pe-1">
            <div className="pb-2.5 border-b border-[var(--ps-border-subtle)] flex items-center justify-between text-xs gap-2">
              <span className="font-medium text-emerald-400">
                {[selectedCluster.city, selectedCluster.region, selectedCluster.countryName].filter(Boolean).join(', ') || t('mapPublicInfra')}
              </span>
              <span className="font-mono tabular-nums text-slate-400 shrink-0">
                {t('mapHitsSuffix', { ips: selectedCluster.endpoints.length, hits: selectedCluster.totalActivity })}
              </span>
            </div>

            {selectedCluster.endpoints.map((ep) => (
              <div key={ep.ip} className="ps-panel-muted p-3.5 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2 pb-1 border-b border-[var(--ps-border-subtle)]">
                  {onInspectIp ? (
                    <button
                      type="button"
                      onClick={() => onInspectIp(stripCidr(ep.ip))}
                      className="font-mono font-semibold text-sky-300 hover:text-sky-200 hover:underline text-start rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
                      dir="ltr"
                    >
                      {stripCidr(ep.ip)}
                    </button>
                  ) : (
                    <span className="font-mono font-semibold text-white" dir="ltr">{stripCidr(ep.ip)}</span>
                  )}
                  <span className="font-mono tabular-nums text-emerald-400 text-[11px]">{t('mapEventsSuffix', { count: ep.activityCount })}</span>
                </div>
                <div className="text-slate-400 space-y-1 pt-0.5 text-[11.5px]">
                  <div className="flex justify-between gap-2">
                    <span>{t('mapCountryLabel')}</span>
                    <span className="text-slate-200 text-end">{ep.countryName || t('commonUnknown')}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span>{t('mapRegionLabel')}</span>
                    <span className="text-slate-200 text-end">{ep.region || t('commonUnknown')}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span>{t('mapCityLabel')}</span>
                    <span className="text-slate-200 text-end">{ep.city || t('commonUnknown')}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span>{t('mapCoordsLabel')}</span>
                    <span className="text-slate-200 font-mono tabular-nums" dir="ltr">
                      {typeof ep.latitude === 'number' && typeof ep.longitude === 'number'
                        ? `${ep.latitude.toFixed(4)}, ${ep.longitude.toFixed(4)}`
                        : t('commonUnknown')}
                    </span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span>ASN</span>
                    <span className="text-slate-200 font-mono" dir="ltr">{ep.asn || t('commonUnknown')}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span>ISP</span>
                    <span className="text-slate-200 truncate text-end">{ep.isp || t('commonUnknown')}</span>
                  </div>
                  <div className="flex justify-between gap-2">
                    <span>{t('mapOrgLabel')}</span>
                    <span className="text-slate-200 truncate text-end">{ep.orgName || t('commonUnknown')}</span>
                  </div>
                  <div className="flex items-center justify-between gap-2 pt-1.5 mt-1 border-t border-[var(--ps-border-subtle)]">
                    <span className="text-[11px]">
                      {t('stunLastObservedCol')}:{' '}
                      <span className="text-slate-300 font-mono tabular-nums" dir="ltr">{formatTimestamp(ep.lastObservedAt)}</span>
                    </span>
                    {onInspectIp && (
                      <button
                        type="button"
                        onClick={() => onInspectIp(stripCidr(ep.ip))}
                        className="text-sky-400 hover:text-sky-300 font-medium whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        {t('mapInspectEndpointBtn')}
                      </button>
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
