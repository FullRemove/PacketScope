import React, { useMemo, useState } from 'react';
import { geoNaturalEarth1, geoPath } from 'd3-geo';
import { feature } from 'topojson-client';
import worldAtlas from 'world-atlas/countries-110m.json';
import { RefreshCw } from 'lucide-react';
import { useI18n } from '../i18n/I18nContext';
import type {
  GeoMosHeatSeverity,
  GeoMosRoleScope,
  MosQualityRating,
  VoipGeoMosHeatmapSummary,
  VoipGeoMosNode,
} from '../types/packetscope';

interface VoipGeoMosHeatmapProps {
  heatmap: VoipGeoMosHeatmapSummary | null;
  scopes?: Record<GeoMosRoleScope, VoipGeoMosHeatmapSummary> | null;
  onRefreshGeo?: () => void;
  refreshingGeo?: boolean;
  onSelectStream?: (streamKey: string) => void;
  onInspectIp?: (ip: string) => void;
}

function severityColorHex(severity: GeoMosHeatSeverity): string {
  switch (severity) {
    case 'healthy':
      return '#22C55E';
    case 'moderate':
      return '#3B82F6';
    case 'degraded':
      return '#F59E0B';
    case 'critical':
      return '#EF4444';
  }
}

function severityTextClass(severity: GeoMosHeatSeverity): string {
  switch (severity) {
    case 'healthy':
      return 'text-emerald-400';
    case 'moderate':
      return 'text-blue-400';
    case 'degraded':
      return 'text-amber-400';
    case 'critical':
      return 'text-red-400';
  }
}

function ratingTextClass(rating: MosQualityRating | null): string {
  switch (rating) {
    case 'excellent':
      return 'text-emerald-400';
    case 'good':
      return 'text-blue-400';
    case 'fair':
      return 'text-amber-400';
    case 'poor':
      return 'text-orange-400';
    case 'bad':
      return 'text-red-400';
    default:
      return 'text-slate-400';
  }
}

export function VoipGeoMosHeatmap({
  heatmap,
  scopes,
  onRefreshGeo,
  refreshingGeo = false,
  onSelectStream,
  onInspectIp,
}: VoipGeoMosHeatmapProps) {
  const { t } = useI18n();
  const [roleScope, setRoleScope] = useState<GeoMosRoleScope>('all');
  const [selectedNodeKey, setSelectedNodeKey] = useState<string | null>(null);
  const [zoom, setZoom] = useState(1);

  const activeData: VoipGeoMosHeatmapSummary | null =
    (scopes && scopes[roleScope]) || heatmap || null;

  const countries = useMemo(() => {
    const topo = worldAtlas as any;
    const fc = feature(topo, topo.objects.countries) as any;
    return fc.features as any[];
  }, []);

  const width = 920;
  const height = 430;

  const projection = useMemo(() => {
    return geoNaturalEarth1()
      .scale(168 * zoom)
      .translate([width / 2, height / 2 + 16]);
  }, [zoom]);

  const pathGen = useMemo(() => geoPath(projection), [projection]);

  const nodes = activeData?.nodes || [];
  const corridors = activeData?.corridors || [];
  const regions = activeData?.regions || [];

  const selectedNode: VoipGeoMosNode | null = useMemo(() => {
    if (!selectedNodeKey) return null;
    return nodes.find((n) => n.key === selectedNodeKey) || null;
  }, [nodes, selectedNodeKey]);

  const ratingLabel = (rating: MosQualityRating | null) => {
    switch (rating) {
      case 'excellent':
        return t('protoMosRatingExcellent');
      case 'good':
        return t('protoMosRatingGood');
      case 'fair':
        return t('protoMosRatingFair');
      case 'poor':
        return t('protoMosRatingPoor');
      case 'bad':
        return t('protoMosRatingBad');
      default:
        return t('commonUnknown');
    }
  };

  const roleBadgeLabel = (roles: Array<'origin' | 'destination'>) => {
    const hasOrigin = roles.includes('origin');
    const hasDest = roles.includes('destination');
    if (hasOrigin && hasDest) return t('protoGeoMosRoleBoth');
    if (hasOrigin) return t('protoGeoMosRoleOrigin');
    return t('protoGeoMosRoleDest');
  };

  const scopeButtons: Array<[GeoMosRoleScope, string]> = [
    ['all', t('protoGeoMosScopeAll')],
    ['origin', t('protoGeoMosScopeOrigin')],
    ['destination', t('protoGeoMosScopeDest')],
  ];

  return (
    <section
      className="ps-panel p-5 space-y-4"
      data-testid="geospatial-mos-heatmap"
    >
      {/* Header & Interactive Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
        <div>
          <h3 className="ps-section-title">
            {t('protoGeoMosTitle')}
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('protoGeoMosSubtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            className="ps-segmented"
            role="group"
            aria-label={t('protoGeoMosTitle')}
          >
            {scopeButtons.map(([scopeId, label]) => (
              <button
                key={scopeId}
                type="button"
                data-testid={`geo-mos-scope-${scopeId}`}
                onClick={() => {
                  setRoleScope(scopeId);
                  setSelectedNodeKey(null);
                }}
                className={`ps-segmented-btn ${
                  roleScope === scopeId ? 'ps-segmented-btn-active' : ''
                }`}
              >
                {label}
              </button>
            ))}
          </div>

          {onRefreshGeo && (
            <button
              type="button"
              onClick={onRefreshGeo}
              disabled={refreshingGeo}
              data-testid="geo-mos-refresh-btn"
              className="ps-btn-ghost"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${refreshingGeo ? 'animate-spin' : ''}`} />
              <span>
                {refreshingGeo ? t('protoGeoMosRefreshingBtn') : t('protoGeoMosRefreshBtn')}
              </span>
            </button>
          )}
        </div>
      </div>

      {/* 4-Metric Telemetry Strip */}
      <div className="ps-metric-strip grid-cols-2 lg:grid-cols-4">
        <div>
          <p className="text-[11px] text-slate-400">{t('protoGeoMosKpiGlobal')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold mt-0.5 flex items-baseline gap-2">
            <span
              className={ratingTextClass(
                activeData?.globalAvgMos !== null && activeData?.globalAvgMos !== undefined
                  ? activeData.globalAvgMos >= 4.3
                    ? 'excellent'
                    : activeData.globalAvgMos >= 4.0
                    ? 'good'
                    : activeData.globalAvgMos >= 3.6
                    ? 'fair'
                    : activeData.globalAvgMos >= 3.1
                    ? 'poor'
                    : 'bad'
                  : null
              )}
              dir="ltr"
            >
              {activeData?.globalAvgMos !== null && activeData?.globalAvgMos !== undefined
                ? activeData.globalAvgMos.toFixed(2)
                : '—'}
            </span>
            {activeData?.globalAvgMos !== null && activeData?.globalAvgMos !== undefined && (
              <span className="text-[11px] text-slate-400 font-sans font-normal" dir="ltr">
                / 4.50
              </span>
            )}
          </p>
        </div>

        <div>
          <p className="text-[11px] text-slate-400">{t('protoGeoMosKpiEndpoints')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-white mt-0.5">
            <span dir="ltr">
              {`${activeData?.geolocatedEndpoints ?? 0} / ${activeData?.totalPublicEndpoints ?? 0}`}
            </span>
          </p>
        </div>

        <div>
          <p className="text-[11px] text-slate-400">{t('protoGeoMosKpiDegraded')}</p>
          <p
            className={`font-mono tabular-nums text-lg font-semibold mt-0.5 ${
              (activeData?.degradedRegionsCount ?? 0) > 0 ? 'text-red-400' : 'text-emerald-400'
            }`}
          >
            <span dir="ltr">{activeData?.degradedRegionsCount ?? 0}</span>
          </p>
        </div>

        <div>
          <p className="text-[11px] text-slate-400">{t('protoGeoMosKpiWorst')}</p>
          {activeData?.worstRegion ? (
            <button
              type="button"
              onClick={() => setSelectedNodeKey(activeData.worstRegion!.primaryNodeKey)}
              className="mt-1 text-start text-xs font-medium hover:underline truncate max-w-full block"
            >
              <span className="text-slate-200">{activeData.worstRegion.countryName}</span>
              <span aria-hidden="true" className="mx-1 text-slate-500">
                ·
              </span>
              <span
                className={`font-mono tabular-nums font-semibold ${ratingTextClass(
                  activeData.worstRegion.mosRating
                )}`}
                dir="ltr"
              >
                {activeData.worstRegion.avgMosScore.toFixed(2)} MOS
              </span>
            </button>
          ) : (
            <p className="text-xs text-slate-500 mt-1.5">{t('protoGeoMosNone')}</p>
          )}
        </div>
      </div>

      {/* Color + Threshold Legend & Zoom Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full bg-emerald-500/80 border border-emerald-400 inline-block" />
            <span>{t('protoGeoMosLegendHealthy')}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full bg-blue-500/80 border border-blue-400 inline-block" />
            <span>{t('protoGeoMosLegendModerate')}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full bg-amber-500/80 border border-amber-400 inline-block" />
            <span>{t('protoGeoMosLegendDegraded')}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-full bg-red-500/80 border border-red-400 inline-block" />
            <span>{t('protoGeoMosLegendCritical')}</span>
          </span>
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

      {/* Main 12-Col Split: World Map + Regional Ranking / Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 space-y-2">
          <div
            className="ps-panel-muted relative overflow-hidden"
            dir="ltr"
          >
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="w-full h-auto block"
              role="img"
              aria-label={t('protoGeoMosTitle')}
            >
              <defs>
                <radialGradient id="geoMosGrad-healthy" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#22C55E" stopOpacity="0.52" />
                  <stop offset="55%" stopColor="#22C55E" stopOpacity="0.18" />
                  <stop offset="100%" stopColor="#22C55E" stopOpacity="0" />
                </radialGradient>
                <radialGradient id="geoMosGrad-moderate" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.55" />
                  <stop offset="55%" stopColor="#3B82F6" stopOpacity="0.2" />
                  <stop offset="100%" stopColor="#3B82F6" stopOpacity="0" />
                </radialGradient>
                <radialGradient id="geoMosGrad-degraded" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#F59E0B" stopOpacity="0.6" />
                  <stop offset="55%" stopColor="#F59E0B" stopOpacity="0.24" />
                  <stop offset="100%" stopColor="#F59E0B" stopOpacity="0" />
                </radialGradient>
                <radialGradient id="geoMosGrad-critical" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#EF4444" stopOpacity="0.68" />
                  <stop offset="55%" stopColor="#EF4444" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#EF4444" stopOpacity="0" />
                </radialGradient>
              </defs>

              <rect width={width} height={height} fill="#060911" />

              {/* Base Countries Layer */}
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

              {/* Public VoIP Corridor Arcs (when both origin and dest are geolocated) */}
              {roleScope === 'all' && (
                <g>
                  {corridors.map((arc) => {
                    const linePath = pathGen({
                      type: 'LineString',
                      coordinates: [
                        [arc.originLon, arc.originLat],
                        [arc.destLon, arc.destLat],
                      ],
                    } as any);
                    if (!linePath) return null;
                    const strokeColor = severityColorHex(arc.heatSeverity);
                    return (
                      <path
                        key={arc.key}
                        d={linePath}
                        fill="none"
                        stroke={strokeColor}
                        strokeWidth={Math.min(3, 1.2 + arc.streamCount * 0.4)}
                        strokeOpacity={0.55}
                        strokeDasharray="4 3"
                      >
                        <title>
                          {`${arc.originLabel} → ${arc.destLabel}: ${arc.avgMosScore.toFixed(2)} MOS (${arc.streamCount} stream(s))`}
                        </title>
                      </path>
                    );
                  })}
                </g>
              )}

              {/* Radial Thermal Heatmap Layer */}
              <g>
                {nodes.map((node) => {
                  const coords = projection([node.longitude, node.latitude]);
                  if (!coords) return null;
                  const [cx, cy] = coords;
                  const heatRadius = Math.min(54, Math.max(24, 22 + Math.sqrt(node.packetCount) * 1.4));
                  return (
                    <circle
                      key={`heat-${node.key}`}
                      cx={cx}
                      cy={cy}
                      r={heatRadius}
                      fill={`url(#geoMosGrad-${node.heatSeverity})`}
                      className="pointer-events-none"
                    />
                  );
                })}
              </g>

              {/* Interactive Cluster Nodes */}
              <g>
                {(() => {
                  const projectedNodes = nodes
                    .map((node) => {
                      const coords = projection([node.longitude, node.latitude]);
                      return coords ? { node, cx: coords[0], cy: coords[1] } : null;
                    })
                    .filter((item): item is { node: VoipGeoMosNode; cx: number; cy: number } => item !== null);

                  // Prioritize selected node and worst-MOS nodes when deciding which floating labels fit without overlapping
                  const labelOrder = [...projectedNodes].sort((a, b) => {
                    const aSel = selectedNode?.key === a.node.key ? -1 : 0;
                    const bSel = selectedNode?.key === b.node.key ? -1 : 0;
                    if (aSel !== bSel) return aSel - bSel;
                    return a.node.avgMosScore - b.node.avgMosScore;
                  });

                  const placedBoxes: Array<{ x: number; y: number }> = [];
                  const showLabelKeys = new Set<string>();
                  for (const item of labelOrder) {
                    const radius = Math.min(11, 6 + item.node.endpoints.length);
                    const lx = item.cx;
                    const ly = item.cy - radius - 6;
                    const collides = placedBoxes.some(
                      (box) => Math.abs(box.x - lx) < 30 && Math.abs(box.y - ly) < 14
                    );
                    if (!collides || selectedNode?.key === item.node.key) {
                      placedBoxes.push({ x: lx, y: ly });
                      showLabelKeys.add(item.node.key);
                    }
                  }

                  return projectedNodes.map(({ node, cx, cy }) => {
                    const isSelected = selectedNode?.key === node.key;
                    const coreColor = severityColorHex(node.heatSeverity);
                    const radius = Math.min(11, 6 + node.endpoints.length);
                    const showLabel = showLabelKeys.has(node.key);

                    return (
                      <g
                        key={node.key}
                        onClick={() => setSelectedNodeKey(node.key)}
                        className="cursor-pointer"
                        role="button"
                        tabIndex={0}
                        data-testid={`geo-mos-node-${node.key}`}
                        aria-label={`${node.regionLabel} average MOS ${node.avgMosScore.toFixed(2)} across ${node.streamCount} stream(s)`}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedNodeKey(node.key);
                          }
                        }}
                      >
                        <circle
                          cx={cx}
                          cy={cy}
                          r={radius + 4}
                          fill="transparent"
                          stroke={isSelected ? '#FFFFFF' : coreColor}
                          strokeWidth={isSelected ? 1.8 : 0.8}
                          strokeOpacity={isSelected ? 0.95 : 0.45}
                        />
                        <circle
                          cx={cx}
                          cy={cy}
                          r={radius}
                          fill={coreColor}
                          stroke="#070B14"
                          strokeWidth={1.5}
                        />
                        {showLabel && (
                          <text
                            x={cx}
                            y={cy - radius - 6}
                            textAnchor="middle"
                            className="fill-slate-100 text-[10px] font-mono font-semibold pointer-events-none"
                            style={{ paintOrder: 'stroke', stroke: '#070B14', strokeWidth: 3 }}
                          >
                            {node.avgMosScore.toFixed(2)}
                          </text>
                        )}
                      </g>
                    );
                  });
                })()}
              </g>
            </svg>

            {nodes.length === 0 && (
              <div className="absolute inset-0 flex items-center justify-center pointer-events-none px-4">
                <div className="px-4 py-2.5 rounded-lg bg-[#0D1526]/95 border border-slate-800 text-xs text-slate-300 text-center max-w-md">
                  {t('protoGeoMosEmpty')}
                </div>
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500">
            <span>{t('mapDisclaimer')}</span>
            <span>
              {t('protoGeoMosCorridorsNote', {
                nodes: nodes.length,
                corridors: roleScope === 'all' ? corridors.length : 0,
              })}
            </span>
          </div>
        </div>

        {/* Right-hand Regional Ranking & Node Inspector */}
        <div className="xl:col-span-4 ps-panel-muted p-4 flex flex-col">
          {!selectedNode ? (
            <>
              <div className="mb-3">
                <h4 className="ps-section-title text-xs">
                  {t('protoGeoMosRegionsTitle')}
                </h4>
                <p className="text-[11px] text-slate-400 mt-1">
                  {t('protoGeoMosRegionsDesc')}
                </p>
              </div>

              {regions.length === 0 ? (
                <div className="ps-empty-well flex-1 p-6">
                  {t('protoGeoMosEmpty')}
                </div>
              ) : (
                <div className="space-y-2 overflow-y-auto max-h-[340px] pe-1">
                  {regions.map((reg) => (
                    <button
                      key={reg.countryKey}
                      type="button"
                      onClick={() => setSelectedNodeKey(reg.primaryNodeKey)}
                      className="ps-panel w-full text-start p-3 hover:bg-[#131f38] transition-colors space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-semibold text-slate-100 truncate">
                          {reg.countryName}
                        </span>
                        <span
                          className={`font-mono tabular-nums text-xs font-semibold shrink-0 ${severityTextClass(
                            reg.heatSeverity
                          )}`}
                          dir="ltr"
                        >
                          {reg.avgMosScore.toFixed(2)} MOS
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                        <span className={ratingTextClass(reg.mosRating)}>
                          {ratingLabel(reg.mosRating)}
                        </span>
                        <span className="font-mono tabular-nums" dir="ltr">
                          {`${reg.streamCount} ${reg.streamCount === 1 ? 'stream' : 'streams'} · ${reg.avgJitterMs.toFixed(1)}ms · ${reg.avgPacketLossPct.toFixed(1)}% loss`}
                        </span>
                      </div>
                    </button>
                  ))}
                </div>
              )}
            </>
          ) : (
            <div className="flex flex-col h-full">
              <div className="pb-2.5 mb-3 border-b border-slate-800/80 flex items-start justify-between gap-2">
                <div>
                  <h4 className="font-display text-xs font-semibold text-white">
                    {selectedNode.regionLabel}
                  </h4>
                  <p className="text-[11px] text-slate-400 mt-0.5">
                    <span
                      className={`font-mono tabular-nums font-semibold ${severityTextClass(
                        selectedNode.heatSeverity
                      )}`}
                      dir="ltr"
                    >
                      {selectedNode.avgMosScore.toFixed(2)} MOS
                    </span>{' '}
                    · {ratingLabel(selectedNode.mosRating)}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedNodeKey(null)}
                  className="ps-btn-ghost px-2.5 py-1 text-[11px]"
                >
                  {t('protoGeoMosBackToRegions')}
                </button>
              </div>

              <div className="space-y-2.5 overflow-y-auto max-h-[320px] pe-1">
                {selectedNode.endpoints.map((ep) => (
                  <div
                    key={ep.ip}
                    className="ps-panel p-3 space-y-1.5 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2">
                      {onInspectIp ? (
                        <button
                          type="button"
                          onClick={() => onInspectIp(ep.ip)}
                          className="font-mono font-semibold text-blue-300 hover:text-blue-200 hover:underline text-start rounded"
                          dir="ltr"
                        >
                          {ep.ip}
                        </button>
                      ) : (
                        <span className="font-mono font-semibold text-white" dir="ltr">
                          {ep.ip}
                        </span>
                      )}
                      <span
                        className={`font-mono tabular-nums font-semibold ${ratingTextClass(
                          ep.mosRating
                        )}`}
                        dir="ltr"
                      >
                        {ep.avgMosScore.toFixed(2)} MOS
                      </span>
                    </div>

                    <div className="text-[11px] text-slate-400 flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className="text-blue-300 font-medium">
                        {roleBadgeLabel(ep.roles)}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono" dir="ltr">
                        {ep.asn || t('commonUnknown')}
                      </span>
                      {ep.isp && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="truncate max-w-[160px]">{ep.isp}</span>
                        </>
                      )}
                    </div>

                    <div className="flex items-center justify-between gap-2 pt-1 text-[11px]">
                      <span className="font-mono tabular-nums text-slate-400" dir="ltr">
                        {`${ep.avgJitterMs.toFixed(1)} ms · ${ep.avgPacketLossPct.toFixed(1)}% · ${ep.packetCount} pkts`}
                      </span>
                      {onSelectStream && (
                        <button
                          type="button"
                          onClick={() => onSelectStream(ep.topStreamKey)}
                          className="text-blue-400 hover:text-blue-300 font-medium whitespace-nowrap shrink-0"
                        >
                          {t('protoGeoMosInspectStream')}
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
