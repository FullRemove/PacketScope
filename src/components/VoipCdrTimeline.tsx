import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes, formatTimestamp, stripCidr } from '../lib/api';
import type {
  CallDetailRecord,
  CallDetailRecordsSummary,
  CdrDisposition,
  CdrMediaType,
  CdrNatPath,
} from '../types/packetscope';

type CdrFilter = 'all' | 'completed' | 'issues' | 'audio' | 'video';

export function VoipCdrTimeline({
  cdr,
  onInspectIp,
}: {
  cdr: CallDetailRecordsSummary | null;
  onInspectIp?: (ip: string) => void;
}) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<CdrFilter>('all');
  const [selectedCallId, setSelectedCallId] = useState<string>('');

  const records = cdr?.records || [];

  const filteredRecords = useMemo(() => {
    return records.filter((r) => {
      if (filter === 'completed') return r.disposition === 'completed';
      if (filter === 'issues') {
        return r.disposition === 'one_way_media' || r.disposition === 'failed';
      }
      if (filter === 'audio') return r.mediaType === 'audio';
      if (filter === 'video') return r.mediaType === 'video';
      return true;
    });
  }, [records, filter]);

  const activeRecord: CallDetailRecord | null =
    filteredRecords.find((r) => r.callId === selectedCallId) || filteredRecords[0] || null;

  const dispositionLabel = (d: CdrDisposition) => {
    switch (d) {
      case 'completed':
        return t('protoCdrDispCompleted');
      case 'one_way_media':
        return t('protoCdrDispOneWay');
      case 'failed':
        return t('protoCdrDispFailed');
      default:
        return t('protoCdrDispActive');
    }
  };

  const dispositionColor = (d: CdrDisposition) => {
    switch (d) {
      case 'completed':
        return 'text-emerald-400';
      case 'one_way_media':
        return 'text-amber-400';
      case 'failed':
        return 'text-red-400';
      default:
        return 'text-blue-400';
    }
  };

  const dispositionDot = (d: CdrDisposition) => {
    switch (d) {
      case 'completed':
        return 'bg-emerald-400';
      case 'one_way_media':
        return 'bg-amber-400';
      case 'failed':
        return 'bg-red-400';
      default:
        return 'bg-blue-400';
    }
  };

  const mediaTypeLabel = (m: CdrMediaType) => {
    switch (m) {
      case 'audio':
        return t('protoCdrMediaAudio');
      case 'video':
        return t('protoCdrMediaVideo');
      default:
        return t('protoCdrMediaSignalingOnly');
    }
  };

  const natPathLabel = (n: CdrNatPath) => {
    switch (n) {
      case 'TURN Relay':
        return t('protoCdrNatTurn');
      case 'STUN ICE':
        return t('protoCdrNatStun');
      default:
        return t('protoCdrNatDirect');
    }
  };

  const filterTabs: Array<[CdrFilter, string]> = [
    ['all', t('protoCdrFilterAll')],
    ['completed', t('protoCdrFilterCompleted')],
    ['issues', t('protoCdrFilterIssues')],
    ['audio', t('protoCdrFilterAudio')],
    ['video', t('protoCdrFilterVideo')],
  ];

  return (
    <section
      className="ps-panel p-5 space-y-4"
      data-testid="voip-cdr-timeline"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h3 className="ps-section-title">{t('protoCdrTitle')}</h3>
          <p className="text-xs text-slate-400 mt-1">{t('protoCdrSubtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {filterTabs.map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setFilter(id)}
              className={`ps-filter-chip ${
                filter === id ? 'ps-filter-chip-active' : ''
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {/* CDR KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 border-y border-slate-800/70 py-3">
        <div>
          <p className="text-[11px] text-slate-400">{t('protoCdrTotalKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-white mt-0.5">
            <span dir="ltr">{(cdr?.totalCalls ?? 0).toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoCdrCompletedKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-emerald-400 mt-0.5">
            <span dir="ltr">{(cdr?.completedCalls ?? 0).toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoCdrDegradedKpi')}</p>
          <p
            className={`font-mono tabular-nums text-xl font-semibold mt-0.5 ${
              (cdr?.oneWayOrFailedCalls ?? 0) > 0 ? 'text-red-400' : 'text-slate-300'
            }`}
          >
            <span dir="ltr">{(cdr?.oneWayOrFailedCalls ?? 0).toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('protoCdrSetupKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-blue-400 mt-0.5">
            <span dir="ltr">
              {cdr?.avgSetupDelayMs !== null && cdr?.avgSetupDelayMs !== undefined
                ? `${cdr.avgSetupDelayMs} ms`
                : '—'}
            </span>
          </p>
        </div>
      </div>

      {filteredRecords.length === 0 ? (
        <div className="ps-empty-well h-36 px-4">
          {t('protoCdrEmpty')}
        </div>
      ) : (
        <div className="space-y-4">
          {/* Active Call Session Detail Strip */}
          {activeRecord && (
            <div className="ps-panel-muted p-3.5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div>
                <p className="text-[11px] text-slate-500">{t('colApplication')}</p>
                <p className="font-medium text-slate-200 mt-0.5">
                  {activeRecord.appLabel} · <span className="text-slate-400">{activeRecord.sensorName}</span>
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-500">{t('protoCdrInspectorCallHash')}</p>
                <p className="font-mono tabular-nums text-slate-300 mt-0.5 truncate">
                  <span dir="ltr">{activeRecord.sipCallIdHash || '—'}</span>
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-500">{t('protoCdrInspectorBreakdown')}</p>
                <p className="font-mono tabular-nums text-slate-200 mt-0.5">
                  <span dir="ltr">
                    {`${activeRecord.signalingPackets} / ${activeRecord.mediaPackets} / ${activeRecord.natPackets}`}
                  </span>
                </p>
              </div>
              <div>
                <p className="text-[11px] text-slate-500">{t('protoCdrInspectorBytes')}</p>
                <p className="font-mono tabular-nums text-blue-300 mt-0.5">
                  <span dir="ltr">{formatBytes(activeRecord.totalBytes)}</span>
                </p>
              </div>
            </div>
          )}

          {/* Correlated Call Detail Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-start text-xs border-collapse">
              <thead>
                <tr className="ps-table-head">
                  <th className="py-2 pe-3 font-medium text-start">{t('protoCdrTimeCol')}</th>
                  <th className="py-2 px-3 font-medium text-start">{t('protoCdrEndpointsCol')}</th>
                  <th className="py-2 px-3 font-medium text-start">{t('protoCdrStackCol')}</th>
                  <th className="py-2 px-3 font-medium text-start">{t('protoCdrNatCol')}</th>
                  <th className="py-2 px-3 font-medium text-end">{t('protoCdrSetupCol')}</th>
                  <th className="py-2 px-3 font-medium text-end">{t('protoCdrQualityCol')}</th>
                  <th className="py-2 ps-3 font-medium text-end">{t('protoCdrDispCol')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filteredRecords.map((rec) => {
                  const isSelected = activeRecord?.callId === rec.callId;
                  return (
                    <tr
                      key={rec.callId}
                      onClick={() => setSelectedCallId(rec.callId)}
                      className={`ps-tr cursor-pointer ${
                        isSelected ? 'bg-blue-950/35' : ''
                      }`}
                    >
                      <td className="py-2.5 pe-3 font-mono tabular-nums text-slate-300 whitespace-nowrap">
                        <div dir="ltr">{formatTimestamp(rec.startedAt)}</div>
                        <div className="text-[11px] text-slate-500" dir="ltr">
                          {`${rec.durationSec.toFixed(1)}s`}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                        <span dir="ltr">
                          {onInspectIp ? (
                            <>
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onInspectIp(stripCidr(rec.initiatorIp));
                                }}
                                className="text-blue-300 hover:text-blue-200 hover:underline rounded"
                              >
                                {stripCidr(rec.initiatorIp)}
                              </button>
                              {' ↔ '}
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onInspectIp(stripCidr(rec.responderIp));
                                }}
                                className="text-emerald-300 hover:text-emerald-200 hover:underline rounded"
                              >
                                {stripCidr(rec.responderIp)}
                              </button>
                            </>
                          ) : (
                            `${rec.initiatorIp} ↔ ${rec.responderIp}`
                          )}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <div className="font-mono text-blue-300" dir="ltr">
                          {`${rec.signalingProtocol} / ${rec.mediaProtocol}`}
                        </div>
                        <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                          <span>{mediaTypeLabel(rec.mediaType)}</span>
                          {rec.codecLabel ? (
                            <>
                              <span className="text-slate-600">·</span>
                              <span className="font-mono text-slate-500" dir="ltr">
                                {rec.codecLabel}
                              </span>
                            </>
                          ) : null}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 whitespace-nowrap">
                        {natPathLabel(rec.natPath)}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap">
                        <span dir="ltr">
                          {rec.setupDelayMs !== null ? `${rec.setupDelayMs} ms` : '—'}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-end whitespace-nowrap">
                        {rec.mosScore !== null ? (
                          <span
                            dir="ltr"
                            className={
                              rec.mosScore >= 4.0
                                ? 'text-emerald-400'
                                : rec.mosScore >= 3.6
                                ? 'text-amber-400'
                                : 'text-red-400'
                            }
                          >
                            {`${rec.mosScore.toFixed(2)} MOS`}
                            <span className="text-slate-500 ms-1">
                              ({(rec.packetLossPct ?? 0).toFixed(1)}%)
                            </span>
                          </span>
                        ) : (
                          <span className="text-slate-500">—</span>
                        )}
                      </td>
                      <td className="py-2.5 ps-3 text-end whitespace-nowrap">
                        <span className="inline-flex items-center justify-end gap-1.5">
                          <span
                            className={`w-2 h-2 rounded-sm shrink-0 ${dispositionDot(rec.disposition)}`}
                          />
                          <span className={`font-medium ${dispositionColor(rec.disposition)}`}>
                            {dispositionLabel(rec.disposition)}
                          </span>
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
