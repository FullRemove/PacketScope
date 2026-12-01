import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import {
  packVoipSignalingCircles,
  type SignalingPackInput,
} from '../intelligence/voipSignalingPack';

function formatShortTime(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toISOString().slice(11, 19);
}

export function VoipSignalingPackChart({
  summary,
}: {
  summary: SignalingPackInput[];
}) {
  const { t } = useI18n();
  const [selectedProtocol, setSelectedProtocol] = useState<string | null>(null);
  const [hoveredProtocol, setHoveredProtocol] = useState<string | null>(null);

  const pack = useMemo(
    () =>
      packVoipSignalingCircles(summary, {
        width: 360,
        height: 310,
        padding: 18,
        gap: 6,
      }),
    [summary]
  );

  const focusedProtocol = hoveredProtocol || selectedProtocol || pack.circles[0]?.protocol || null;
  const activeCircle =
    pack.circles.find((c) => c.protocol === focusedProtocol) || pack.circles[0] || null;

  return (
    <section
      className="ps-panel p-5 space-y-4"
      data-testid="voip-signaling-pack"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-2">
        <div>
          <h3 className="ps-section-title">
            {t('protoSignalingPackTitle')}
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('protoSignalingPackSubtitle')}</p>
        </div>
        <span className="text-[11px] text-slate-400 shrink-0">
          {t('protoSignalingPackScaleNote')}
        </span>
      </div>

      {/* Telemetry Summary Strip */}
      <div className="ps-metric-strip grid-cols-2 lg:grid-cols-4">
        <div>
          <p className="text-[11px] text-slate-400">{t('protoSignalingPackTotal')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-emerald-400 mt-0.5">
            <span dir="ltr">{pack.totalSignalingPackets.toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoSignalingPackProtocols')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-white mt-0.5">
            <span dir="ltr">{pack.protocolCount}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoSignalingPackDominant')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-blue-400 mt-0.5 truncate">
            <span dir="ltr">
              {pack.dominantProtocol
                ? `${pack.dominantProtocol} (${pack.dominantSharePct.toFixed(1)}%)`
                : '—'}
            </span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoSignalingPackConfirmedRate')}</p>
          <p className="font-mono tabular-nums text-lg font-semibold text-slate-200 mt-0.5">
            <span dir="ltr">
              {pack.totalSignalingPackets > 0 ? `${pack.confirmedPct.toFixed(1)}%` : '—'}
            </span>
          </p>
        </div>
      </div>

      {pack.circles.length === 0 ? (
        <div className="ps-empty-well h-44 px-4">
          {t('protoSignalingPackEmpty')}
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
          {/* Interactive SVG Circular Pack Canvas */}
          <div
            className="ps-panel-muted lg:col-span-6 p-3 flex flex-col items-center justify-center"
            dir="ltr"
          >
            <svg
              viewBox={`0 0 ${pack.width} ${pack.height}`}
              className="w-full max-w-[360px] h-auto select-none"
              role="img"
              aria-label={t('protoSignalingPackTitle')}
            >
              {/* Subtle containment ring framing the cluster */}
              <circle
                cx={pack.outerRing.cx}
                cy={pack.outerRing.cy}
                r={pack.outerRing.r}
                fill="none"
                stroke="#1e293b"
                strokeWidth="1"
                strokeDasharray="4 4"
              />
              <circle
                cx={pack.outerRing.cx}
                cy={pack.outerRing.cy}
                r={Number((pack.outerRing.r * 0.52).toFixed(2))}
                fill="none"
                stroke="#0f172a"
                strokeWidth="1"
              />

              {pack.circles.map((circle) => {
                const isActive = activeCircle?.protocol === circle.protocol;
                const showName = circle.r >= 17;
                const showShare = circle.r >= 28;
                const showCount = circle.r >= 46;
                const nameFontSize =
                  circle.r >= 52 ? 14 : circle.r >= 34 ? 12 : circle.r >= 22 ? 10 : 8.5;

                return (
                  <g
                    key={circle.protocol}
                    className="cursor-pointer focus:outline-none"
                    tabIndex={0}
                    role="button"
                    aria-label={`${circle.protocol}: ${circle.packetCount} packets (${circle.sharePct.toFixed(1)}%)`}
                    onMouseEnter={() => setHoveredProtocol(circle.protocol)}
                    onMouseLeave={() => setHoveredProtocol(null)}
                    onFocus={() => setHoveredProtocol(circle.protocol)}
                    onBlur={() => setHoveredProtocol(null)}
                    onClick={() =>
                      setSelectedProtocol((prev) =>
                        prev === circle.protocol ? null : circle.protocol
                      )
                    }
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        setSelectedProtocol((prev) =>
                          prev === circle.protocol ? null : circle.protocol
                        );
                      }
                    }}
                  >
                    <circle
                      cx={circle.x}
                      cy={circle.y}
                      r={circle.r}
                      fill={circle.palette.fillHex}
                      fillOpacity={isActive ? 0.34 : 0.2}
                      stroke={circle.palette.strokeHex}
                      strokeWidth={isActive ? 2.4 : 1.4}
                    />
                    {isActive && (
                      <circle
                        cx={circle.x}
                        cy={circle.y}
                        r={Math.max(2, circle.r - 4)}
                        fill="none"
                        stroke={circle.palette.strokeHex}
                        strokeOpacity="0.45"
                        strokeWidth="1"
                      />
                    )}
                    {showName && (
                      <text
                        x={circle.x}
                        y={showShare ? circle.y - (showCount ? 8 : 4) : circle.y + 3}
                        textAnchor="middle"
                        fill="#f8fafc"
                        fontSize={nameFontSize}
                        fontWeight="600"
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                      >
                        {circle.protocol}
                      </text>
                    )}
                    {showShare && (
                      <text
                        x={circle.x}
                        y={circle.y + (showCount ? 8 : 11)}
                        textAnchor="middle"
                        fill={circle.palette.strokeHex}
                        fontSize={circle.r >= 44 ? 11 : 9.5}
                        fontWeight="500"
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                      >
                        {`${circle.sharePct.toFixed(1)}%`}
                      </text>
                    )}
                    {showCount && (
                      <text
                        x={circle.x}
                        y={circle.y + 23}
                        textAnchor="middle"
                        fill="#94a3b8"
                        fontSize="9"
                        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                      >
                        {`${circle.packetCount.toLocaleString()} pkts`}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>
            <p className="text-[11px] text-slate-500 mt-1 text-center">
              {t('protoSignalingPackInspectorHint')}
            </p>
          </div>

          {/* Interactive Protocol Breakdown Ledger */}
          <div className="lg:col-span-6 space-y-3">
            {activeCircle && (
              <div className="ps-panel-muted p-3.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    <span
                      className={`w-2.5 h-2.5 rounded-sm shrink-0 ${activeCircle.palette.dotClass}`}
                    />
                    <span
                      className={`font-mono text-sm font-semibold ${activeCircle.palette.textClass}`}
                      dir="ltr"
                    >
                      {activeCircle.protocol}
                    </span>
                  </div>
                  <span className="font-mono tabular-nums text-xs text-slate-300">
                    <span dir="ltr">{activeCircle.packetCount.toLocaleString()}</span>{' '}
                    {t('commonPacketsUnit')} ·{' '}
                    <span dir="ltr">{`${activeCircle.sharePct.toFixed(1)}%`}</span>
                  </span>
                </div>
                <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/70 text-[11px]">
                  <div>
                    <p className="text-slate-500">{t('protoSignalingPackConfirmedShort')}</p>
                    <p className="font-mono tabular-nums text-emerald-400 mt-0.5">
                      <span dir="ltr">{activeCircle.confirmedCount.toLocaleString()}</span>
                    </p>
                  </div>
                  <div>
                    <p className="text-slate-500">{t('protoSignalingPackHeuristicShort')}</p>
                    <p className="font-mono tabular-nums text-amber-400 mt-0.5">
                      <span dir="ltr">{activeCircle.heuristicCount.toLocaleString()}</span>
                    </p>
                  </div>
                  <div>
                    <p className="text-slate-500">{t('trafficLastSeen')}</p>
                    <p className="font-mono tabular-nums text-slate-300 mt-0.5">
                      <span dir="ltr">{formatShortTime(activeCircle.lastSeenAt)}</span>
                    </p>
                  </div>
                </div>
              </div>
            )}

            <div className="divide-y divide-[var(--ps-border-subtle)] border border-[var(--ps-border-subtle)] rounded-lg bg-[#060911]/65 overflow-hidden">
              {pack.circles.map((circle) => {
                const isActive = activeCircle?.protocol === circle.protocol;
                return (
                  <button
                    key={circle.protocol}
                    type="button"
                    onMouseEnter={() => setHoveredProtocol(circle.protocol)}
                    onMouseLeave={() => setHoveredProtocol(null)}
                    onClick={() =>
                      setSelectedProtocol((prev) =>
                        prev === circle.protocol ? null : circle.protocol
                      )
                    }
                    className={`w-full text-start px-3.5 py-2.5 transition-colors space-y-1.5 ${
                      isActive ? 'bg-slate-800/45' : 'hover:bg-slate-800/25'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3 text-xs">
                      <span className="flex items-center gap-2 min-w-0">
                        <span
                          className={`w-2.5 h-2.5 rounded-sm shrink-0 ${circle.palette.dotClass}`}
                        />
                        <span
                          className={`font-mono font-semibold ${circle.palette.textClass}`}
                          dir="ltr"
                        >
                          {circle.protocol}
                        </span>
                      </span>
                      <span
                        className="font-mono tabular-nums text-slate-200 shrink-0"
                        dir="ltr"
                      >
                        {`${circle.packetCount.toLocaleString()} (${circle.sharePct.toFixed(1)}%)`}
                      </span>
                    </div>
                    <svg
                      viewBox="0 0 100 3"
                      preserveAspectRatio="none"
                      className="w-full h-1 rounded-sm overflow-hidden block"
                      aria-hidden="true"
                    >
                      <rect x="0" y="0" width="100" height="3" fill="#0f172a" />
                      <rect
                        x="0"
                        y="0"
                        width={Math.max(1.5, circle.sharePct)}
                        height="3"
                        fill={circle.palette.strokeHex}
                      />
                    </svg>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
