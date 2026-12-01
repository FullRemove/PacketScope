import React from 'react';
import { useI18n } from '../i18n/I18nContext';
import type { MosQualityRating, RtpJitterAnalysisSummary } from '../types/packetscope';

export function VoipMosModule({
  analysis,
  selectedStreamKey,
  onSelectStream,
}: {
  analysis: RtpJitterAnalysisSummary | null;
  selectedStreamKey: string;
  onSelectStream: (streamKey: string) => void;
}) {
  const { t } = useI18n();
  const streams = analysis?.streams || [];
  const activeStream =
    streams.find((s) => s.streamKey === selectedStreamKey) || streams[0] || null;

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

  const ratingColor = (rating: MosQualityRating | null) => {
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
  };

  const barColor = (rating: MosQualityRating | null) => {
    switch (rating) {
      case 'excellent':
        return 'bg-emerald-500';
      case 'good':
        return 'bg-blue-500';
      case 'fair':
        return 'bg-amber-500';
      case 'poor':
        return 'bg-orange-500';
      case 'bad':
        return 'bg-red-500';
      default:
        return 'bg-slate-600';
    }
  };

  const displayMos = activeStream ? activeStream.mosScore : analysis?.overallMosScore ?? 0;
  const displayRating = activeStream ? activeStream.mosRating : analysis?.overallMosRating ?? null;
  const displayRFactor = activeStream ? activeStream.rFactor : 0;
  const displayLossPct = activeStream
    ? activeStream.packetLossPct
    : analysis?.overallAvgLossPct ?? 0;
  const displayEffLatency = activeStream ? activeStream.effectiveLatencyMs : 0;
  const mosProgressPct =
    displayMos > 0 ? Math.min(100, Math.max(4, ((displayMos - 1.0) / 3.5) * 100)) : 0;

  return (
    <section className="ps-panel p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2">
        <div>
          <h3 className="ps-section-title">{t('protoMosTitle')}</h3>
          <p className="text-xs text-slate-400 mt-1">{t('protoMosSubtitle')}</p>
        </div>
        <span className="text-[11px] font-mono text-slate-400 shrink-0" dir="ltr">
          {t('protoMosScaleNote')}
        </span>
      </div>

      {!activeStream ? (
        <div className="ps-empty-well h-36 px-4">
          {t('protoMosEmpty')}
        </div>
      ) : (
        <>
          {/* Active Stream E-Model Telemetry Strip */}
          <div className="ps-metric-strip grid-cols-1 sm:grid-cols-2 lg:grid-cols-4">
            <div className="space-y-1.5">
              <div className="flex items-baseline justify-between gap-2">
                <p className="text-[11px] text-slate-400">{t('protoMosAvgScore')}</p>
                <span className={`text-xs font-semibold ${ratingColor(displayRating)}`}>
                  {ratingLabel(displayRating)}
                </span>
              </div>
              <div className="flex items-baseline gap-1.5" dir="ltr">
                <span
                  className={`font-mono tabular-nums text-2xl font-semibold ${ratingColor(displayRating)}`}
                >
                  {displayMos.toFixed(2)}
                </span>
                <span className="font-mono text-xs text-slate-500">/ 4.50</span>
              </div>
              <div className="h-2 w-full bg-[#060911] border border-white/[0.04] rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all rounded-full ${barColor(displayRating)}`}
                  style={{ width: `${mosProgressPct}%` }}
                />
              </div>
            </div>

            <div>
              <p className="text-[11px] text-slate-400">{t('protoMosRFactor')}</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-slate-100 mt-1" dir="ltr">
                {displayRFactor.toFixed(1)}
                <span className="text-xs text-slate-500 font-normal ms-1">/ 100</span>
              </p>
            </div>

            <div>
              <p className="text-[11px] text-slate-400">{t('protoMosPacketLoss')}</p>
              <p
                className={`font-mono tabular-nums text-2xl font-semibold mt-1 ${
                  displayLossPct >= 5
                    ? 'text-red-400'
                    : displayLossPct >= 1
                    ? 'text-amber-400'
                    : 'text-emerald-400'
                }`}
                dir="ltr"
              >
                {displayLossPct.toFixed(2)}%
                <span className="text-xs text-slate-400 font-normal ms-2">
                  ({activeStream.estimatedLostPackets} {t('commonPacketsUnit')})
                </span>
              </p>
            </div>

            <div>
              <p className="text-[11px] text-slate-400">{t('protoMosEffLatency')}</p>
              <p className="font-mono tabular-nums text-2xl font-semibold text-blue-400 mt-1" dir="ltr">
                {displayEffLatency.toFixed(1)}
                <span className="text-xs text-slate-500 font-normal ms-1">ms</span>
              </p>
            </div>
          </div>

          {/* Per-Stream MOS Comparison Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-2 pe-3 font-medium text-start">{t('protoMosStreamCol')}</th>
                  <th className="py-2 px-3 font-medium text-start">{t('colSensor')}</th>
                  <th className="py-2 px-3 font-medium text-start">{t('protoMosCodecCol')}</th>
                  <th className="py-2 px-3 font-medium text-end">{t('protoMosPacketsCol')}</th>
                  <th className="py-2 px-3 font-medium text-end">{t('protoMosJitterCol')}</th>
                  <th className="py-2 px-3 font-medium text-end">{t('protoMosLossCol')}</th>
                  <th className="py-2 ps-3 font-medium text-end">{t('protoMosScoreCol')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--ps-border-subtle)]">
                {streams.map((stream) => {
                  const isSelected = stream.streamKey === activeStream.streamKey;
                  return (
                    <tr
                      key={stream.streamKey}
                      onClick={() => onSelectStream(stream.streamKey)}
                      className={`ps-tr cursor-pointer ${
                        isSelected ? 'bg-blue-950/35' : ''
                      }`}
                    >
                      <td className="py-2.5 pe-3 font-mono tabular-nums text-slate-200 whitespace-nowrap" dir="ltr">
                        <span className="text-blue-400 font-semibold me-1.5">{stream.protocol}</span>
                        {`${stream.srcIp}:${stream.srcPort} → ${stream.dstIp}:${stream.dstPort}`}
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 whitespace-nowrap">
                        {stream.sensorName}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap" dir="ltr">
                        <span>{stream.codecLabel || '—'}</span>
                        {stream.ssrc && (
                          <span className="text-slate-500 ms-1.5">{stream.ssrc}</span>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap" dir="ltr">
                        {`${stream.packetCount} / ${stream.estimatedLostPackets}`}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap" dir="ltr">
                        {`${stream.avgJitterMs.toFixed(1)} / ${stream.maxJitterMs.toFixed(1)} ms`}
                      </td>
                      <td
                        className={`py-2.5 px-3 font-mono tabular-nums text-end whitespace-nowrap ${
                          stream.packetLossPct >= 5
                            ? 'text-red-400'
                            : stream.packetLossPct >= 1
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                        }`}
                        dir="ltr"
                      >
                        <span>{`${stream.packetLossPct.toFixed(2)}%`}</span>
                        <span className="text-[10px] text-slate-500 ms-1.5">
                          {stream.lossMethod === 'sequence'
                            ? t('protoMosLossSeq')
                            : t('protoMosLossCadence')}
                        </span>
                      </td>
                      <td className="py-2.5 ps-3 text-end whitespace-nowrap">
                        <span className="inline-flex items-center justify-end gap-2">
                          <span
                            className={`font-mono tabular-nums font-semibold ${ratingColor(stream.mosRating)}`}
                            dir="ltr"
                          >
                            {stream.mosScore.toFixed(2)}
                          </span>
                          <span className={`text-[11px] font-medium ${ratingColor(stream.mosRating)}`}>
                            {ratingLabel(stream.mosRating)}
                          </span>
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
