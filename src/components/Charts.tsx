import React, { useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes } from '../lib/api';
import type {
  JitterStabilityStatus,
  MinuteVolumePoint,
  RtpJitterAnalysisSummary,
} from '../types/packetscope';

interface TimelinePoint {
  bucket: string;
  packets: number;
  bytes: number;
}

export function RealtimeLast60mChart({ data }: { data: MinuteVolumePoint[] }) {
  const { t } = useI18n();

  if (!data || data.length === 0) {
    return (
      <div className="ps-empty-well h-52 px-4">
        {t('chartNoVolume')}
      </div>
    );
  }

  return (
    <div className="w-full h-56" dir="ltr" data-testid="overview-recharts-60m">
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 14, left: -12, bottom: 4 }}>
          <defs>
            <linearGradient id="psRealtime60mGrad" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#38BDF8" stopOpacity={0.28} />
              <stop offset="100%" stopColor="#38BDF8" stopOpacity={0.0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="rgba(148, 163, 184, 0.1)" strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="label"
            stroke="#94A3B8"
            tick={{ fill: '#94A3B8', fontSize: 10, fontFamily: 'var(--font-mono)' }}
            tickLine={false}
            axisLine={{ stroke: 'rgba(148, 163, 184, 0.14)' }}
            minTickGap={26}
          />
          <YAxis
            allowDecimals={false}
            stroke="#94A3B8"
            tick={{ fill: '#94A3B8', fontSize: 10, fontFamily: 'var(--font-mono)' }}
            tickLine={false}
            axisLine={false}
            width={42}
          />
          <Tooltip
            content={({ active, payload }) => {
              if (!active || !payload || payload.length === 0) return null;
              const point = payload[0].payload as MinuteVolumePoint;
              return (
                <div className="rounded-lg bg-[#090e19]/95 backdrop-blur-md border border-slate-700/80 px-3 py-2 text-[11px] shadow-2xl font-mono">
                  <p className="text-slate-400">{point.label} UTC</p>
                  <p className="text-sky-300 font-semibold mt-0.5 tabular-nums">
                    {point.packets.toLocaleString()} {t('commonPacketsUnit')}
                  </p>
                  <p className="text-emerald-400 tabular-nums">{formatBytes(point.bytes)}</p>
                </div>
              );
            }}
          />
          <Area
            type="monotone"
            dataKey="packets"
            stroke="#38BDF8"
            strokeWidth={2}
            fill="url(#psRealtime60mGrad)"
            dot={false}
            activeDot={{ r: 4, fill: '#38BDF8', stroke: '#060911', strokeWidth: 2 }}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TrafficVolumeChart({ data }: { data: TimelinePoint[] }) {
  const { t } = useI18n();

  if (!data || data.length === 0) {
    return (
      <div className="ps-empty-well h-52 px-4">
        {t('chartNoVolume')}
      </div>
    );
  }

  const maxPackets = Math.max(1, ...data.map((d) => d.packets));
  const width = 640;
  const height = 200;
  const padLeft = 44;
  const padRight = 14;
  const padTop = 16;
  const padBottom = 28;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const points = data.map((d, idx) => {
    const x = padLeft + (data.length === 1 ? innerW / 2 : (idx / (data.length - 1)) * innerW);
    const y = padTop + innerH - (d.packets / maxPackets) * innerH;
    return { x, y, ...d };
  });

  const linePath = points.map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(' ');
  const areaPath = `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`;

  return (
    <div className="w-full overflow-hidden" dir="ltr">
      <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-52" role="img" aria-label={t('chartTrafficVolume')}>
        <defs>
          <linearGradient id="psAreaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.34" />
            <stop offset="100%" stopColor="#3B82F6" stopOpacity="0.01" />
          </linearGradient>
        </defs>
        {[0, 0.5, 1].map((frac) => {
          const y = padTop + innerH * (1 - frac);
          const val = Math.round(maxPackets * frac);
          return (
            <g key={frac}>
              <line x1={padLeft} y1={y} x2={width - padRight} y2={y} stroke="rgba(148, 163, 184, 0.12)" strokeDasharray="3 3" />
              <text x={padLeft - 6} y={y + 3} textAnchor="end" className="fill-slate-400 text-[10px] font-mono tabular-nums">
                {val}
              </text>
            </g>
          );
        })}
        <path d={areaPath} fill="url(#psAreaGrad)" />
        <path d={linePath} fill="none" stroke="#60A5FA" strokeWidth="2" strokeLinejoin="round" />
        {points.map((p) => (
          <g key={p.bucket}>
            <circle cx={p.x} cy={p.y} r="3.5" fill="#34D399" stroke="#060911" strokeWidth="1.5">
              <title>{`${p.bucket.slice(11, 16)} UTC · ${p.packets} ${t('commonPacketsUnit')}`}</title>
            </circle>
          </g>
        ))}
        {points
          .filter((_, idx) => idx === 0 || idx === points.length - 1 || idx === Math.floor(points.length / 2))
          .map((p) => (
            <text
              key={`lbl-${p.bucket}`}
              x={p.x}
              y={height - 8}
              textAnchor="middle"
              className="fill-slate-400 text-[10px] font-mono tabular-nums"
            >
              {p.bucket.slice(11, 16)}
            </text>
          ))}
      </svg>
    </div>
  );
}

export function HorizontalDistributionList({
  items,
  accent = 'blue',
  emptyText,
  onItemClick,
}: {
  items: Array<{ name: string; count: number; secondary?: string }>;
  accent?: 'blue' | 'green';
  emptyText?: string;
  onItemClick?: (name: string) => void;
}) {
  const { t } = useI18n();

  if (!items || items.length === 0) {
    return (
      <div className="ps-empty-well py-10 px-4">
        {emptyText || t('commonNoData')}
      </div>
    );
  }

  const total = Math.max(1, items.reduce((sum, i) => sum + i.count, 0));
  const maxVal = Math.max(1, ...items.map((i) => i.count));
  const barColor =
    accent === 'green'
      ? 'bg-gradient-to-r from-emerald-600 to-teal-400'
      : 'bg-gradient-to-r from-blue-600 to-sky-400';

  return (
    <div className="space-y-3">
      {items.map((item) => {
        const pct = ((item.count / total) * 100).toFixed(1);
        const widthPct = Math.max(3, (item.count / maxVal) * 100);
        return (
          <div key={item.name} className="space-y-1.5">
            <div className="flex items-center justify-between text-xs gap-2">
              <span className="text-slate-200 font-medium truncate min-w-0 flex-1" dir="ltr">
                {onItemClick ? (
                  <button
                    type="button"
                    onClick={() => onItemClick(item.name)}
                    className="text-sky-300 hover:text-sky-200 hover:underline font-mono font-medium truncate text-start rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer"
                  >
                    {item.name}
                  </button>
                ) : (
                  item.name
                )}
                {item.secondary && <span className="text-slate-500 font-normal ms-1.5">· {item.secondary}</span>}
              </span>
              <span className="font-mono tabular-nums text-slate-300 shrink-0 text-[11px]" dir="ltr">
                {item.count.toLocaleString()} <span className="text-slate-500">({pct}%)</span>
              </span>
            </div>
            <div className="h-2 w-full bg-[#060911] border border-white/[0.04] rounded-full overflow-hidden">
              <div className={`h-full rounded-full transition-all duration-300 ${barColor}`} style={{ width: `${widthPct}%` }} />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function RtpJitterChart({
  analysis,
  selectedStreamKey,
  onSelectStream,
}: {
  analysis: RtpJitterAnalysisSummary | null;
  selectedStreamKey: string;
  onSelectStream: (streamKey: string) => void;
}) {
  const { t } = useI18n();
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const streams = analysis?.streams || [];
  const activeStream =
    streams.find((s) => s.streamKey === selectedStreamKey) || streams[0] || null;

  const statusText = (status: JitterStabilityStatus) => {
    if (status === 'unstable') return t('protoJitterStatusUnstable');
    if (status === 'elevated') return t('protoJitterStatusElevated');
    return t('protoJitterStatusStable');
  };

  const statusColor = (status: JitterStabilityStatus) => {
    if (status === 'unstable') return 'text-red-400';
    if (status === 'elevated') return 'text-amber-400';
    return 'text-emerald-400';
  };

  const points = activeStream?.points || [];
  const maxY = Math.max(
    60,
    Math.ceil(
      Math.max(55, ...points.map((p) => Math.max(p.jitterMs, p.smoothedJitterMs))) / 10
    ) * 10
  );

  const width = 760;
  const height = 228;
  const padLeft = 48;
  const padRight = 54;
  const padTop = 16;
  const padBottom = 30;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const coords = points.map((pt, idx) => {
    const x =
      padLeft + (points.length === 1 ? innerW / 2 : (idx / (points.length - 1)) * innerW);
    const ySmooth = padTop + innerH - (pt.smoothedJitterMs / maxY) * innerH;
    const yInstant = padTop + innerH - (pt.jitterMs / maxY) * innerH;
    return { ...pt, x, ySmooth, yInstant };
  });

  const smoothLinePath = coords
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.ySmooth.toFixed(1)}`)
    .join(' ');
  const smoothAreaPath =
    coords.length > 0
      ? `${smoothLinePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`
      : '';

  const yWarn = padTop + innerH - (30 / maxY) * innerH;
  const yCrit = padTop + innerH - (50 / maxY) * innerH;
  const inspected = hoveredIdx !== null ? coords[hoveredIdx] : coords[coords.length - 1];

  return (
    <section className="ps-panel p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h3 className="ps-section-title">
              {t('protoJitterTitle')}
            </h3>
            {activeStream && (
              <span className={`text-xs font-semibold ${statusColor(activeStream.status)}`}>
                · {statusText(activeStream.status)}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1">{t('protoJitterSubtitle')}</p>
        </div>

        {streams.length > 0 && (
          <div className="flex items-center gap-2 shrink-0">
            <label htmlFor="rtp-stream-select" className="text-xs text-slate-400 whitespace-nowrap">
              {t('protoJitterStreamSelect')}
            </label>
            <select
              id="rtp-stream-select"
              value={activeStream?.streamKey || ''}
              onChange={(e) => {
                setHoveredIdx(null);
                onSelectStream(e.target.value);
              }}
              dir="ltr"
              className="ps-select px-2.5 py-1.5 font-mono max-w-full sm:max-w-[440px]"
            >
              {streams.map((s) => (
                <option key={s.streamKey} value={s.streamKey}>
                  {`${s.protocol} · ${s.srcIp}:${s.srcPort} → ${s.dstIp}:${s.dstPort} (${s.packetCount} pkts)`}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>

      {/* Key Jitter Telemetry Strip */}
      <div className="ps-metric-strip grid-cols-2 lg:grid-cols-4">
        <div>
          <p className="text-[11px] text-slate-400">{t('protoJitterStreams')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-white mt-0.5" dir="ltr">
            {analysis?.totalStreams ?? 0}
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoJitterAvg')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-blue-400 mt-0.5" dir="ltr">
            {(activeStream ? activeStream.avgJitterMs : analysis?.overallAvgJitterMs ?? 0).toFixed(2)} ms
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoJitterPeak')}</p>
          <p
            className={`font-mono tabular-nums text-lg font-semibold mt-0.5 ${
              (activeStream?.maxJitterMs ?? 0) >= 50
                ? 'text-red-400'
                : (activeStream?.maxJitterMs ?? 0) >= 30
                ? 'text-amber-400'
                : 'text-emerald-400'
            }`}
            dir="ltr"
          >
            {(activeStream ? activeStream.maxJitterMs : analysis?.overallPeakJitterMs ?? 0).toFixed(2)} ms
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoJitterInstability')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-amber-400 mt-0.5" dir="ltr">
            {activeStream ? activeStream.instabilityCount : analysis?.instabilityEvents ?? 0}
          </p>
        </div>
      </div>

      {!activeStream ? (
        <div className="ps-empty-well h-52 px-4">
          {t('protoJitterEmpty')}
        </div>
      ) : points.length === 0 ? (
        <div className="ps-empty-well h-44 px-4 text-slate-400">
          {t('protoJitterInsufficientPoints', {
            stream: `${activeStream.srcIp}:${activeStream.srcPort} → ${activeStream.dstIp}:${activeStream.dstPort}`,
            count: activeStream.packetCount,
          })}
        </div>
      ) : (
        <div className="space-y-2.5">
          {/* Interactive Hover Readout & Legend */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-sky-400 inline-block" />
                {t('protoJitterLegendSmoothed')}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2 h-2 rounded-full bg-cyan-300 inline-block" />
                {t('protoJitterLegendInstant')}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 border-t border-dashed border-amber-400 inline-block" />
                {t('protoJitterLegendWarn')}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 border-t border-dashed border-red-400 inline-block" />
                {t('protoJitterLegendCrit')}
              </span>
            </div>

            {inspected && (
              <div className="ps-panel-muted font-mono tabular-nums text-slate-300 px-2.5 py-1" dir="ltr">
                {`#${inspected.index} · ${inspected.observedAt.slice(11, 23)} · ${t('protoJitterSmoothedShort')} ${inspected.smoothedJitterMs.toFixed(1)} ms · ${t('protoJitterDeltaShort')} ${inspected.jitterMs.toFixed(1)} ms · ${t('protoJitterIntervalLabel')} ${inspected.intervalMs.toFixed(1)} ms`}
              </div>
            )}
          </div>

          <div className="ps-panel-muted w-full overflow-hidden p-2" dir="ltr">
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="w-full h-56"
              role="img"
              aria-label={t('protoJitterTitle')}
            >
              <defs>
                <linearGradient id="psJitterAreaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38BDF8" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#38BDF8" stopOpacity="0.02" />
                </linearGradient>
              </defs>

              {[0, 0.25, 0.5, 0.75, 1].map((frac) => {
                const y = padTop + innerH * (1 - frac);
                const val = Math.round(maxY * frac);
                return (
                  <g key={frac}>
                    <line
                      x1={padLeft}
                      y1={y}
                      x2={width - padRight}
                      y2={y}
                      stroke="rgba(148, 163, 184, 0.12)"
                      strokeDasharray="3 3"
                    />
                    <text
                      x={padLeft - 8}
                      y={y + 3}
                      textAnchor="end"
                      className="fill-slate-400 text-[10px] font-mono tabular-nums"
                    >
                      {`${val}ms`}
                    </text>
                  </g>
                );
              })}

              {/* 30ms Warning Threshold */}
              <line
                x1={padLeft}
                y1={yWarn}
                x2={width - padRight}
                y2={yWarn}
                stroke="#F59E0B"
                strokeWidth="1.25"
                strokeDasharray="5 4"
                opacity="0.85"
              />
              <text
                x={width - padRight + 6}
                y={yWarn + 3}
                className="fill-amber-400 text-[10px] font-mono tabular-nums"
              >
                30ms
              </text>

              {/* 50ms Unstable Threshold */}
              <line
                x1={padLeft}
                y1={yCrit}
                x2={width - padRight}
                y2={yCrit}
                stroke="#EF4444"
                strokeWidth="1.25"
                strokeDasharray="5 4"
                opacity="0.9"
              />
              <text
                x={width - padRight + 6}
                y={yCrit + 3}
                className="fill-red-400 text-[10px] font-mono tabular-nums"
              >
                50ms
              </text>

              {/* Smoothed RFC 3550 jitter curve */}
              <path d={smoothAreaPath} fill="url(#psJitterAreaGrad)" />
              <path
                d={smoothLinePath}
                fill="none"
                stroke="#38BDF8"
                strokeWidth="2.2"
                strokeLinejoin="round"
              />

              {/* Instantaneous delta stems + points */}
              {coords.map((p, idx) => {
                const isCrit = p.jitterMs >= 50;
                const isWarn = p.jitterMs >= 30 && p.jitterMs < 50;
                const ptColor = isCrit ? '#F87171' : isWarn ? '#FBBF24' : '#67E8F9';
                const isHovered = hoveredIdx === idx;
                return (
                  <g key={`${p.index}-${p.observedAt}`}>
                    <line
                      x1={p.x}
                      y1={padTop + innerH}
                      x2={p.x}
                      y2={p.yInstant}
                      stroke={ptColor}
                      strokeWidth={isHovered ? '2.5' : '1.5'}
                      opacity={isCrit || isWarn ? '0.65' : '0.3'}
                    />
                    <circle
                      cx={p.x}
                      cy={p.yInstant}
                      r={isHovered ? 5 : 3.5}
                      fill={ptColor}
                      stroke="#060911"
                      strokeWidth="1.2"
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredIdx(idx)}
                      onFocus={() => setHoveredIdx(idx)}
                    >
                      <title>{`#${p.index} (${p.observedAt.slice(11, 23)}) · Delta: ${p.jitterMs} ms · Smoothed: ${p.smoothedJitterMs} ms · Interval: ${p.intervalMs} ms`}</title>
                    </circle>
                  </g>
                );
              })}

              {/* X-axis timestamps */}
              {coords
                .filter(
                  (_, idx) =>
                    idx === 0 ||
                    idx === coords.length - 1 ||
                    idx === Math.floor(coords.length / 2)
                )
                .map((p) => (
                  <text
                    key={`x-${p.index}`}
                    x={p.x}
                    y={height - 8}
                    textAnchor="middle"
                    className="fill-slate-400 text-[10px] font-mono tabular-nums"
                  >
                    {p.observedAt.slice(11, 23)}
                  </text>
                ))}
            </svg>
          </div>
        </div>
      )}
    </section>
  );
}
