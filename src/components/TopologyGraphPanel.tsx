import React, { useEffect, useMemo, useState } from 'react';
import { apiClient, formatBytes } from '../lib/api';
import type { TopologyEdge, TopologyGraphSummary, TopologyNode } from '../intelligence/topologyGraph';
import { useI18n } from '../i18n/I18nContext';

interface TopologyGraphPanelProps {
  sensorId?: string;
  refreshSignal: number;
  onInspectIp: (ip: string) => void;
}

export function TopologyGraphPanel({ sensorId, refreshSignal, onInspectIp }: TopologyGraphPanelProps) {
  const { t } = useI18n();
  const [graph, setGraph] = useState<TopologyGraphSummary | null>(null);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [hoveredEdgeId, setHoveredEdgeId] = useState<string | null>(null);

  useEffect(() => {
    const qs = sensorId ? `?sensorId=${encodeURIComponent(sensorId)}` : '';
    void apiClient.request<TopologyGraphSummary>(`/api/topology${qs}`).then(setGraph).catch(() => setGraph(null));
  }, [sensorId, refreshSignal]);

  const layout = useMemo(() => {
    const nodes = graph?.nodes || [];
    const edges = graph?.edges || [];
    const internal = nodes.filter((n) => n.kind === 'internal_host').slice(0, 12);
    const external = nodes.filter((n) => n.kind === 'external_endpoint').slice(0, 12);

    const width = 900;
    const rows = Math.max(internal.length, external.length, 1);
    const rowGap = 38;
    const topPad = 42;
    const height = Math.max(260, topPad * 2 + rows * rowGap);

    const posMap = new Map<string, { x: number; y: number; node: TopologyNode }>();

    internal.forEach((n, idx) => {
      const step = (height - topPad * 2) / Math.max(1, internal.length);
      posMap.set(n.id, { x: 185, y: topPad + step * idx + step / 2, node: n });
    });

    external.forEach((n, idx) => {
      const step = (height - topPad * 2) / Math.max(1, external.length);
      posMap.set(n.id, { x: width - 210, y: topPad + step * idx + step / 2, node: n });
    });

    const positionedEdges = edges
      .map((e) => {
        const src = posMap.get(e.source);
        const dst = posMap.get(e.target);
        if (!src || !dst) return null;
        return { edge: e, src, dst };
      })
      .filter((item): item is { edge: TopologyEdge; src: { x: number; y: number; node: TopologyNode }; dst: { x: number; y: number; node: TopologyNode } } => item !== null);

    return { width, height, internal, external, posMap, positionedEdges };
  }, [graph]);

  const activeEdge = useMemo(() => {
    if (!hoveredEdgeId) return null;
    return layout.positionedEdges.find((p) => p.edge.id === hoveredEdgeId)?.edge || null;
  }, [hoveredEdgeId, layout.positionedEdges]);

  return (
    <section className="ps-panel p-5 space-y-4" data-testid="topology-graph-panel">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="ps-section-title">{t('topoTitle')}</h3>
          <p className="text-xs text-slate-400 mt-0.5">{t('topoSubtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-xs">
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <span className="w-2.5 h-2.5 rounded-xs bg-blue-500 inline-block" />
            <span>
              {t('topoInternalLabel')} ({graph?.internalHostsCount ?? 0})
            </span>
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <span className="w-2.5 h-2.5 rounded-xs bg-emerald-500 inline-block" />
            <span>
              {t('topoExternalLabel')} ({graph?.externalEndpointsCount ?? 0})
            </span>
          </span>
          <span className="font-mono tabular-nums text-slate-400" dir="ltr">
            {t('topoFlowsMapped', { count: graph?.totalFlowsMapped ?? 0 })}
          </span>
        </div>
      </div>

      {(!graph || graph.nodes.length === 0) ? (
        <div className="ps-empty-well h-52 px-4">{t('topoEmpty')}</div>
      ) : (
        <div className="space-y-3">
          <div className="ps-panel-muted overflow-x-auto p-3" dir="ltr">
            <svg
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              className="w-full h-auto min-w-[680px] block"
              role="img"
              aria-label={t('topoTitle')}
            >
              <text x="185" y="22" textAnchor="middle" className="fill-slate-400 text-[11px] font-medium">
                {t('topoInternalCol')}
              </text>
              <text x={layout.width - 210} y="22" textAnchor="middle" className="fill-slate-400 text-[11px] font-medium">
                {t('topoExternalCol')}
              </text>

              {/* Flow Edges */}
              <g>
                {layout.positionedEdges.map(({ edge, src, dst }) => {
                  const isHighlighted =
                    hoveredEdgeId === edge.id ||
                    selectedNodeId === edge.source ||
                    selectedNodeId === edge.target;
                  const sameColumn = Math.abs(src.x - dst.x) < 10;
                  const d = sameColumn
                    ? `M ${src.x} ${src.y} C ${src.x + 85} ${src.y}, ${dst.x + 85} ${dst.y}, ${dst.x} ${dst.y}`
                    : `M ${src.x} ${src.y} C ${(src.x + dst.x) / 2} ${src.y}, ${(src.x + dst.x) / 2} ${dst.y}, ${dst.x} ${dst.y}`;
                  const strokeWidth = Math.min(4.5, Math.max(1.25, Math.log2(edge.packetCount + 1) * 0.75));
                  return (
                    <path
                      key={edge.id}
                      d={d}
                      fill="none"
                      stroke={isHighlighted ? '#38BDF8' : edge.isExternal ? '#34D399' : '#60A5FA'}
                      strokeWidth={isHighlighted ? strokeWidth + 1 : strokeWidth}
                      strokeOpacity={isHighlighted ? 0.92 : selectedNodeId ? 0.14 : 0.4}
                      className="cursor-pointer transition-opacity"
                      onMouseEnter={() => setHoveredEdgeId(edge.id)}
                      onMouseLeave={() => setHoveredEdgeId(null)}
                    >
                      <title>{`${edge.source} → ${edge.target}: ${edge.packetCount} pkts (${edge.protocols.join(', ')})`}</title>
                    </path>
                  );
                })}
              </g>

              {/* Internal Nodes */}
              {layout.internal.map((n) => {
                const pos = layout.posMap.get(n.id)!;
                const isSelected = selectedNodeId === n.id;
                return (
                  <g
                    key={n.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={() => {
                      setSelectedNodeId(n.id);
                      onInspectIp(n.ip);
                    }}
                    onMouseEnter={() => setSelectedNodeId(n.id)}
                    onMouseLeave={() => setSelectedNodeId(null)}
                    className="cursor-pointer"
                    role="button"
                    tabIndex={0}
                    data-testid={`topo-node-${n.ip}`}
                    aria-label={`Inspect internal host ${n.ip}`}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onInspectIp(n.ip);
                      }
                    }}
                  >
                    <rect
                      x="-165"
                      y="-13"
                      width="165"
                      height="26"
                      rx="7"
                      fill={isSelected ? '#172554' : '#0d1525'}
                      stroke={isSelected ? '#60A5FA' : 'rgba(148, 163, 184, 0.2)'}
                      strokeWidth={isSelected ? 1.5 : 1}
                    />
                    <circle cx="-11" cy="0" r="3.5" fill="#60A5FA" />
                    <text x="-21" y="3.5" textAnchor="end" className="fill-slate-100 text-[10.5px] font-mono">
                      {n.ip}
                    </text>
                  </g>
                );
              })}

              {/* External Nodes */}
              {layout.external.map((n) => {
                const pos = layout.posMap.get(n.id)!;
                const isSelected = selectedNodeId === n.id;
                const meta = [n.countryCode, n.asn].filter(Boolean).join(' · ');
                return (
                  <g
                    key={n.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    onClick={() => {
                      setSelectedNodeId(n.id);
                      onInspectIp(n.ip);
                    }}
                    onMouseEnter={() => setSelectedNodeId(n.id)}
                    onMouseLeave={() => setSelectedNodeId(null)}
                    className="cursor-pointer"
                    role="button"
                    tabIndex={0}
                    data-testid={`topo-node-${n.ip}`}
                    aria-label={`Inspect external endpoint ${n.ip}`}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onInspectIp(n.ip);
                      }
                    }}
                  >
                    <rect
                      x="0"
                      y="-13"
                      width="195"
                      height="26"
                      rx="7"
                      fill={isSelected ? '#064E3B' : '#0d1525'}
                      stroke={isSelected ? '#34D399' : 'rgba(148, 163, 184, 0.2)'}
                      strokeWidth={isSelected ? 1.5 : 1}
                    />
                    <circle cx="11" cy="0" r="3.5" fill="#34D399" />
                    <text x="21" y="3.5" textAnchor="start" className="fill-slate-100 text-[10.5px] font-mono">
                      {n.ip}
                    </text>
                    {meta && (
                      <text x="187" y="3.5" textAnchor="end" className="fill-slate-400 text-[9px] font-mono">
                        {meta}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
            <span>{t('topoClickHint')}</span>
            {activeEdge && (
              <span className="font-mono text-sky-300" dir="ltr">
                {`${activeEdge.source} → ${activeEdge.target} · ${activeEdge.packetCount} pkts · ${formatBytes(activeEdge.byteCount)} · ${activeEdge.protocols.join(', ')}`}
              </span>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
