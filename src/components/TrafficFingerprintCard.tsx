import React, { useMemo, useState } from 'react';
import { useI18n } from '../i18n/I18nContext';
import { formatBytes } from '../lib/api';
import type {
  TrafficBehaviorClass,
  TrafficFingerprintSummary,
} from '../types/packetscope';

type BehaviorFilter = 'all' | 'voice_call' | 'video_call' | 'text_chat';

export function TrafficFingerprintCard({
  fingerprints,
}: {
  fingerprints: TrafficFingerprintSummary | null;
}) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<BehaviorFilter>('all');

  const flows = fingerprints?.flows || [];

  const filteredFlows = useMemo(() => {
    if (filter === 'all') return flows;
    return flows.filter((f) => f.behavior === filter);
  }, [flows, filter]);

  const behaviorLabel = (behavior: TrafficBehaviorClass) => {
    switch (behavior) {
      case 'voice_call':
        return t('appsFingerprintBehVoice');
      case 'video_call':
        return t('appsFingerprintBehVideo');
      case 'text_chat':
        return t('appsFingerprintBehChat');
      case 'nat_control':
        return t('appsFingerprintBehNat');
      default:
        return t('appsFingerprintBehSignaling');
    }
  };

  const behaviorColor = (behavior: TrafficBehaviorClass) => {
    switch (behavior) {
      case 'voice_call':
        return 'text-emerald-400';
      case 'video_call':
        return 'text-blue-400';
      case 'text_chat':
        return 'text-cyan-400';
      case 'nat_control':
        return 'text-amber-400';
      default:
        return 'text-slate-400';
    }
  };

  const behaviorDot = (behavior: TrafficBehaviorClass) => {
    switch (behavior) {
      case 'voice_call':
        return 'bg-emerald-400';
      case 'video_call':
        return 'bg-blue-400';
      case 'text_chat':
        return 'bg-cyan-400';
      case 'nat_control':
        return 'bg-amber-400';
      default:
        return 'bg-slate-400';
    }
  };

  const filterTabs: Array<[BehaviorFilter, string]> = [
    ['all', t('appsFingerprintFilterAll')],
    ['voice_call', t('appsFingerprintBehVoice')],
    ['video_call', t('appsFingerprintBehVideo')],
    ['text_chat', t('appsFingerprintBehChat')],
  ];

  return (
    <section
      className="ps-panel p-5 space-y-4"
      data-testid="traffic-fingerprint-card"
    >
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <h3 className="ps-section-title">
            {t('appsFingerprintTitle')}
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('appsFingerprintSubtitle')}</p>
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

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 border-y border-slate-800/70 py-3">
        <div>
          <p className="text-[11px] text-slate-400">{t('appsFingerprintTotalKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-white mt-0.5">
            <span dir="ltr">{(fingerprints?.totalAnalyzedFlows ?? 0).toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('appsFingerprintVoiceKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-emerald-400 mt-0.5">
            <span dir="ltr">{(fingerprints?.voiceCallFlows ?? 0).toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('appsFingerprintVideoKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-blue-400 mt-0.5">
            <span dir="ltr">{(fingerprints?.videoCallFlows ?? 0).toLocaleString()}</span>
          </p>
        </div>
        <div>
          <p className="text-[11px] text-slate-400">{t('appsFingerprintChatKpi')}</p>
          <p className="font-mono tabular-nums text-xl font-semibold text-cyan-400 mt-0.5">
            <span dir="ltr">{(fingerprints?.textChatFlows ?? 0).toLocaleString()}</span>
          </p>
        </div>
      </div>

      {filteredFlows.length === 0 ? (
        <div className="ps-empty-well h-32 px-4">
          {t('appsFingerprintEmpty')}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-start text-xs border-collapse">
            <thead>
              <tr className="ps-table-head">
                <th className="py-2 pe-2.5 font-medium text-start">
                  {t('appsFingerprintEndpointsCol')}
                </th>
                <th className="py-2 px-2.5 font-medium text-start">{t('appsFingerprintAppCol')}</th>
                <th className="py-2 px-2.5 font-medium text-start">
                  {t('appsFingerprintBehaviorCol')}
                </th>
                <th className="py-2 px-2.5 font-medium text-end">
                  {t('appsFingerprintCadenceCol')}
                </th>
                <th className="py-2 px-2.5 font-medium text-end">
                  {t('appsFingerprintSymmetryCol')}
                </th>
                <th className="py-2 ps-2.5 font-medium text-start">
                  {t('appsFingerprintReasonCol')}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredFlows.slice(0, 20).map((flow) => (
                <tr key={flow.flowId} className="ps-tr">
                  <td className="py-2.5 pe-2.5 font-mono tabular-nums text-slate-200 whitespace-nowrap">
                    <span dir="ltr">{`${flow.endpointA} ↔ ${flow.endpointB}`}</span>
                  </td>
                  <td className="py-2.5 px-2.5 whitespace-nowrap">
                    <div className="text-slate-200 font-medium">{flow.appLabel}</div>
                    <div className="font-mono text-[11px] text-slate-400" dir="ltr">
                      {`${flow.protocol} · ${flow.transport}`}
                    </div>
                  </td>
                  <td className="py-2.5 px-2.5 whitespace-nowrap">
                    <div className="flex items-center gap-2">
                      <span
                        className={`w-2 h-2 rounded-sm shrink-0 ${behaviorDot(flow.behavior)}`}
                      />
                      <span className={`font-medium ${behaviorColor(flow.behavior)}`}>
                        {behaviorLabel(flow.behavior)}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500" dir="ltr">
                        {flow.confidence}
                      </span>
                    </div>
                  </td>
                  <td className="py-2.5 px-2.5 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap">
                    <span dir="ltr">
                      {`${flow.avgPacketBytes} B · ${flow.medianIntervalMs} ms`}
                    </span>
                  </td>
                  <td className="py-2.5 px-2.5 font-mono tabular-nums text-end text-slate-300 whitespace-nowrap">
                    <span dir="ltr">
                      {`${Math.round(flow.bidirectionalRatio * 100)}% · ${flow.packetCount} pkts (${formatBytes(flow.totalBytes)})`}
                    </span>
                  </td>
                  <td className="py-2.5 ps-2.5 text-slate-400 min-w-[210px] max-w-[290px] whitespace-normal leading-snug">
                    {flow.reason}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
