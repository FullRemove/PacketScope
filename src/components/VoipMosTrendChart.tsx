import React, { useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import type {
  RtpJitterAnalysisSummary,
  VoipDegradationPattern,
} from '../types/packetscope';

export function VoipMosTrendChart({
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

  const timeline = activeStream?.mosTimeline || [];

  const patternText = (pattern: VoipDegradationPattern | undefined) => {
    if (pattern === 'chronic_degradation') return t('protoMosTrendPatternChronic');
    if (pattern === 'transient_hiccup') return t('protoMosTrendPatternHiccup');
    return t('protoMosTrendPatternHealthy');
  };

  const patternColor = (pattern: VoipDegradationPattern | undefined) => {
    if (pattern === 'chronic_degradation') return 'text-red-400';
    if (pattern === 'transient_hiccup') return 'text-amber-400';
    return 'text-emerald-400';
  };

  const mosDotColor = (mos: number) => {
    if (mos >= 4.0) return '#34D399';
    if (mos >= 3.6) return '#FBBF24';
    return '#F87171';
  };

  const lineStroke =
    activeStream?.mosPattern === 'chronic_degradation'
      ? '#F87171'
      : activeStream?.mosPattern === 'transient_hiccup'
      ? '#38BDF8'
      : '#34D399';

  const lineLegendBg =
    activeStream?.mosPattern === 'chronic_degradation'
      ? 'bg-red-400'
      : activeStream?.mosPattern === 'transient_hiccup'
      ? 'bg-sky-400'
      : 'bg-emerald-400';

  const width = 760;
  const height = 228;
  const padLeft = 44;
  const padRight = 52;
  const padTop = 16;
  const padBottom = 30;
  const innerW = width - padLeft - padRight;
  const innerH = height - padTop - padBottom;

  const yForMos = (mos: number) => {
    const clamped = Math.min(4.5, Math.max(1.0, mos));
    const norm = (clamped - 1.0) / 3.5;
    return padTop + innerH * (1 - norm);
  };

  const coords = timeline.map((pt, idx) => {
    const x =
      padLeft + (timeline.length === 1 ? innerW / 2 : (idx / (timeline.length - 1)) * innerW);
    const y = yForMos(pt.mosScore);
    return { ...pt, x, y };
  });

  const linePath = coords
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');
  const areaPath =
    coords.length > 0
      ? `${linePath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} L ${coords[0].x.toFixed(1)} ${(padTop + innerH).toFixed(1)} Z`
      : '';

  const yToll = yForMos(4.0);
  const yFair = yForMos(3.6);
  const degradedBandHeight = padTop + innerH - yFair;
  const inspected = hoveredIdx !== null ? coords[hoveredIdx] : coords[coords.length - 1];

  return (
    <section className="ps-panel p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-3">
            <h3 className="ps-section-title">
              {t('protoMosTrendTitle')}
            </h3>
            {activeStream && timeline.length >= 2 && (
              <span className={`text-xs font-semibold ${patternColor(activeStream.mosPattern)}`}>
                {patternText(activeStream.mosPattern)}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400 mt-1">{t('protoMosTrendSubtitle')}</p>
        </div>

        {streams.length > 0 && (
          <div className="flex items-center gap-2 shrink-0">
            <label htmlFor="mos-trend-stream-select" className="text-xs text-slate-400 whitespace-nowrap">
              {t('protoJitterStreamSelect')}
            </label>
            <select
              id="mos-trend-stream-select"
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

      {/* Session Degradation Pattern & MOS Extremes */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 border-y border-slate-800/70 py-3">
        <div>
          <p className="text-[11px] text-slate-400">{t('protoMosTrendPatternLabel')}</p>
          <p className={`text-sm font-semibold mt-1 ${patternColor(activeStream?.mosPattern)}`}>
            {activeStream && timeline.length >= 2
              ? patternText(activeStream.mosPattern)
              : t('commonUnknown')}
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoMosTrendMin')}</p>
          <p
            className={`font-mono tabular-nums text-lg font-semibold mt-0.5 ${
              (activeStream?.minMosScore ?? 0) < 3.6
                ? 'text-red-400'
                : (activeStream?.minMosScore ?? 0) < 4.0
                ? 'text-amber-400'
                : 'text-emerald-400'
            }`}
            dir="ltr"
          >
            {activeStream && timeline.length >= 1 ? activeStream.minMosScore.toFixed(2) : '—'}
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoMosTrendPeak')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-emerald-400 mt-0.5" dir="ltr">
            {activeStream && timeline.length >= 1 ? activeStream.maxMosScore.toFixed(2) : '—'}
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoMosTrendDegradedWindows')}</p>
          <p
            className={`font-mono tabular-nums text-lg font-semibold mt-0.5 ${
              (activeStream?.degradedWindows ?? 0) > 0 ? 'text-amber-400' : 'text-emerald-400'
            }`}
            dir="ltr"
          >
            {activeStream ? `${activeStream.degradedWindows} / ${timeline.length}` : '0 / 0'}
          </p>
        </div>
      </div>

      {!activeStream || timeline.length < 2 ? (
        <div className="ps-empty-well h-48 px-4">
          {t('protoMosTrendEmpty')}
        </div>
      ) : (
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <span className={`w-3 h-0.5 inline-block ${lineLegendBg}`} />
                {t('protoMosTrendLegendLine')}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 border-t border-dashed border-emerald-400 inline-block" />
                {t('protoMosTrendLegendTollFloor')}
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 border-t border-dashed border-amber-400 inline-block" />
                {t('protoMosTrendLegendFairFloor')}
              </span>
            </div>

            {inspected && (
              <div
                className="ps-panel-muted font-mono tabular-nums text-slate-300 px-2.5 py-1"
                dir="ltr"
              >
                {`W${inspected.index} · ${inspected.startedAt.slice(11, 23)}–${inspected.observedAt.slice(11, 23)} · MOS ${inspected.mosScore.toFixed(2)} · R ${inspected.rFactor.toFixed(1)} · Jitter ${inspected.avgJitterMs.toFixed(1)} ms · Loss ${inspected.packetLossPct.toFixed(1)}%`}
              </div>
            )}
          </div>

          <div className="ps-panel-muted w-full overflow-hidden p-2" dir="ltr">
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="w-full h-56"
              role="img"
              aria-label={t('protoMosTrendTitle')}
            >
              <defs>
                <linearGradient id="psMosTrendAreaGrad" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={lineStroke} stopOpacity="0.24" />
                  <stop offset="100%" stopColor={lineStroke} stopOpacity="0.02" />
                </linearGradient>
              </defs>

              {/* Degraded zone (< 3.6 MOS) */}
              <rect
                x={padLeft}
                y={yFair}
                width={innerW}
                height={degradedBandHeight}
                fill="#EF4444"
                opacity="0.06"
              />

              {[1.0, 2.0, 3.0, 4.0, 4.5].map((tick) => {
                const y = yForMos(tick);
                return (
                  <g key={tick}>
                    <line
                      x1={padLeft}
                      y1={y}
                      x2={width - padRight}
                      y2={y}
                      stroke="#1E293B"
                      strokeDasharray="3 3"
                    />
                    <text
                      x={padLeft - 8}
                      y={y + 3}
                      textAnchor="end"
                      className="fill-slate-500 text-[10px] font-mono tabular-nums"
                    >
                      {tick.toFixed(1)}
                    </text>
                  </g>
                );
              })}

              {/* 4.0 Toll Quality Floor */}
              <line
                x1={padLeft}
                y1={yToll}
                x2={width - padRight}
                y2={yToll}
                stroke="#34D399"
                strokeWidth="1.2"
                strokeDasharray="5 4"
                opacity="0.75"
              />
              <text
                x={width - padRight + 6}
                y={yToll + 3}
                className="fill-emerald-400 text-[10px] font-mono tabular-nums"
              >
                4.0
              </text>

              {/* 3.6 Degradation Threshold */}
              <line
                x1={padLeft}
                y1={yFair}
                x2={width - padRight}
                y2={yFair}
                stroke="#F59E0B"
                strokeWidth="1.25"
                strokeDasharray="5 4"
                opacity="0.9"
              />
              <text
                x={width - padRight + 6}
                y={yFair + 3}
                className="fill-amber-400 text-[10px] font-mono tabular-nums"
              >
                3.6
              </text>

              <path d={areaPath} fill="url(#psMosTrendAreaGrad)" />
              <path
                d={linePath}
                fill="none"
                stroke={lineStroke}
                strokeWidth="2.2"
                strokeLinejoin="round"
              />

              {coords.map((p, idx) => {
                const isHovered = hoveredIdx === idx;
                const dotFill = mosDotColor(p.mosScore);
                return (
                  <g key={`${p.index}-${p.observedAt}`}>
                    <circle
                      cx={p.x}
                      cy={p.y}
                      r={isHovered ? 5.5 : 3.8}
                      fill={dotFill}
                      stroke="#070B14"
                      strokeWidth="1.4"
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredIdx(idx)}
                      onFocus={() => setHoveredIdx(idx)}
                    >
                      <title>{`W${p.index} (${p.startedAt.slice(11, 23)}–${p.observedAt.slice(11, 23)}) · MOS ${p.mosScore.toFixed(2)} · Jitter ${p.avgJitterMs.toFixed(1)} ms · Loss ${p.packetLossPct.toFixed(1)}%`}</title>
                    </circle>
                  </g>
                );
              })}

              {coords
                .filter(
                  (_, idx) =>
                    idx === 0 ||
                    idx === coords.length - 1 ||
                    idx === Math.floor(coords.length / 2)
                )
                .map((p) => (
                  <text
                    key={`tx-${p.index}`}
                    x={p.x}
                    y={height - 8}
                    textAnchor="middle"
                    className="fill-slate-500 text-[10px] font-mono tabular-nums"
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
