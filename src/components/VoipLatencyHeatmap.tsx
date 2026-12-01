import React, { useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import type {
  LatencyCellSeverity,
  VoipLatencyHeatmapCell,
  VoipLatencyHeatmapRow,
  VoipLatencyHeatmapSummary,
} from '../types/packetscope';

export function VoipLatencyHeatmap({
  heatmap,
  onSelectEndpoint,
}: {
  heatmap: VoipLatencyHeatmapSummary | null;
  onSelectEndpoint?: (srcIp: string, dstIp: string, protocol: string) => void;
}) {
  const { t } = useI18n();
  const [inspected, setInspected] = useState<{
    row: VoipLatencyHeatmapRow;
    cell: VoipLatencyHeatmapCell;
  } | null>(null);

  const rows = heatmap?.rows || [];
  const buckets = heatmap?.buckets || [];

  const cellClasses = (severity: LatencyCellSeverity, isActive: boolean) => {
    const ring = isActive ? 'ring-1 ring-white/80' : '';
    switch (severity) {
      case 'bottleneck':
        return `bg-red-500/60 border-red-400/70 text-red-100 ${ring}`;
      case 'elevated':
        return `bg-orange-500/45 border-orange-400/60 text-orange-100 ${ring}`;
      case 'moderate':
        return `bg-amber-500/30 border-amber-400/50 text-amber-100 ${ring}`;
      case 'nominal':
        return `bg-emerald-500/25 border-emerald-500/40 text-emerald-200 ${ring}`;
      default:
        return `bg-[#060911] border-[var(--ps-border-subtle)] text-slate-600 ${ring}`;
    }
  };

  const activeBucket = inspected ? buckets[inspected.cell.bucketIndex] : null;

  return (
    <section className="ps-panel p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h3 className="ps-section-title">
            {t('protoHeatmapTitle')}
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('protoHeatmapSubtitle')}</p>
        </div>

        {/* Severity Legend */}
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400 shrink-0">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-sm bg-emerald-500/30 border border-emerald-500/50 inline-block" />
            {t('protoHeatmapLegendNominal')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-sm bg-amber-500/35 border border-amber-400/55 inline-block" />
            {t('protoHeatmapLegendModerate')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-sm bg-orange-500/50 border border-orange-400/65 inline-block" />
            {t('protoHeatmapLegendElevated')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-sm bg-red-500/65 border border-red-400/75 inline-block" />
            {t('protoHeatmapLegendBottleneck')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-3 rounded-sm bg-[#060911] border border-[var(--ps-border-strong)] inline-block" />
            {t('protoHeatmapLegendNoData')}
          </span>
        </div>
      </div>

      {/* Bottleneck Correlation Metrics Strip */}
      <div className="ps-metric-strip grid-cols-2 lg:grid-cols-4">
        <div>
          <p className="text-[11px] text-slate-400">{t('protoHeatmapEndpoints')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-white mt-0.5" dir="ltr">
            {heatmap?.totalEndpoints ?? 0}
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoHeatmapSpikes')}</p>
          <p
            className={`font-mono tabular-nums text-lg font-semibold mt-0.5 ${
              (heatmap?.correlatedSpikes ?? 0) > 0 ? 'text-red-400' : 'text-emerald-400'
            }`}
            dir="ltr"
          >
            {heatmap?.correlatedSpikes ?? 0}
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoHeatmapPeakDelay')}</p>
          <p
            className={`font-mono tabular-nums text-lg font-semibold mt-0.5 ${
              (heatmap?.peakDelayMs ?? 0) >= 100
                ? 'text-red-400'
                : (heatmap?.peakDelayMs ?? 0) >= 65
                ? 'text-orange-400'
                : (heatmap?.peakDelayMs ?? 0) >= 35
                ? 'text-amber-400'
                : 'text-emerald-400'
            }`}
            dir="ltr"
          >
            {(heatmap?.peakDelayMs ?? 0).toFixed(1)} ms
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoHeatmapBottleneck')}</p>
          <p className="font-mono tabular-nums text-xs font-medium text-slate-200 mt-1.5 truncate" dir="ltr">
            {heatmap?.bottleneckEndpoint || t('protoHeatmapNoneDetected')}
          </p>
        </div>
      </div>

      {rows.length === 0 || buckets.length === 0 ? (
        <div className="ps-empty-well h-40 px-4">
          {t('protoHeatmapEmpty')}
        </div>
      ) : (
        <div className="space-y-2.5">
          {inspected && activeBucket && (
            <div
              className="ps-panel-muted flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-300 px-3 py-1.5"
              dir="ltr"
            >
              <span>
                {`${inspected.row.protocol} · ${inspected.row.srcIp} → ${inspected.row.dstIp}`}
              </span>
              <span>
                {`${activeBucket.startAt.slice(11, 23)} – ${activeBucket.endAt.slice(11, 23)} · ${
                  inspected.cell.sampleCount > 0
                    ? `Peak ${inspected.cell.maxIntervalMs.toFixed(1)} ms · Avg ${inspected.cell.avgIntervalMs.toFixed(1)} ms (${inspected.cell.sampleCount} ${t('protoHeatmapSamples')})`
                    : t('protoHeatmapLegendNoData')
                }`}
              </span>
            </div>
          )}

          <div className="ps-panel-muted overflow-x-auto p-3" dir="ltr">
            <div className="min-w-[740px]">
              {/* Synchronized Time Slice Header */}
              <div
                className="grid items-end gap-1.5 pb-2 border-b border-slate-800/80"
                style={{
                  gridTemplateColumns: `240px repeat(${buckets.length}, minmax(36px, 1fr)) 74px`,
                }}
              >
                <div className="text-[11px] font-medium text-slate-400">
                  {t('protoHeatmapEndpointCol')}
                </div>
                {buckets.map((b, idx) => (
                  <div
                    key={b.index}
                    className={`text-center font-mono tabular-nums text-[10px] ${
                      b.concurrentElevatedCount >= 2
                        ? 'text-red-400 font-semibold'
                        : 'text-slate-500'
                    }`}
                    title={`${b.startAt.slice(11, 23)} – ${b.endAt.slice(11, 23)}`}
                  >
                    {idx === 0 ||
                    idx === buckets.length - 1 ||
                    idx % 3 === 0 ||
                    b.concurrentElevatedCount >= 2
                      ? b.label
                      : `T${idx + 1}`}
                  </div>
                ))}
                <div className="text-end font-mono text-[10px] leading-tight text-slate-400">
                  {t('protoHeatmapPeakDelay')}
                </div>
              </div>

              {/* Endpoint Rows */}
              <div className="divide-y divide-slate-800/50">
                {rows.map((row) => (
                  <div
                    key={row.endpointKey}
                    className="grid items-center gap-1.5 py-2"
                    style={{
                      gridTemplateColumns: `240px repeat(${buckets.length}, minmax(36px, 1fr)) 74px`,
                    }}
                  >
                    <button
                      type="button"
                      onClick={() =>
                        onSelectEndpoint?.(row.srcIp, row.dstIp, row.protocol)
                      }
                      className="text-start font-mono tabular-nums text-[11px] text-slate-200 hover:text-blue-300 transition-colors truncate pe-2"
                      title={`${row.protocol} · ${row.srcIp} → ${row.dstIp} (${row.packetCount} pkts)`}
                    >
                      <span className="text-blue-400 font-semibold me-1.5">
                        {row.protocol}
                      </span>
                      {`${row.srcIp} → ${row.dstIp}`}
                    </button>

                    {row.cells.map((cell) => {
                      const isActive =
                        inspected?.row.endpointKey === row.endpointKey &&
                        inspected?.cell.bucketIndex === cell.bucketIndex;
                      const bucket = buckets[cell.bucketIndex];
                      return (
                        <button
                          key={cell.bucketIndex}
                          type="button"
                          onMouseEnter={() => setInspected({ row, cell })}
                          onFocus={() => setInspected({ row, cell })}
                          onClick={() => {
                            setInspected({ row, cell });
                            onSelectEndpoint?.(row.srcIp, row.dstIp, row.protocol);
                          }}
                          className={`h-7 rounded border font-mono tabular-nums text-[10px] flex items-center justify-center transition-colors ${cellClasses(
                            cell.severity,
                            isActive
                          )}`}
                          title={
                            cell.sampleCount > 0
                              ? `${row.protocol} ${row.srcIp} → ${row.dstIp} @ ${bucket?.label}: Peak ${cell.maxIntervalMs} ms (Avg ${cell.avgIntervalMs} ms, ${cell.sampleCount} ${t('protoHeatmapSamples')})`
                              : `${row.protocol} ${row.srcIp} → ${row.dstIp} @ ${bucket?.label}: ${t('protoHeatmapLegendNoData')}`
                          }
                        >
                          {cell.sampleCount > 0 ? Math.round(cell.maxIntervalMs) : ''}
                        </button>
                      );
                    })}

                    <div
                      className={`text-end font-mono tabular-nums text-[11px] font-semibold ${
                        row.peakIntervalMs >= 100
                          ? 'text-red-400'
                          : row.peakIntervalMs >= 65
                          ? 'text-orange-400'
                          : row.peakIntervalMs >= 35
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {row.peakIntervalMs.toFixed(0)} ms
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
