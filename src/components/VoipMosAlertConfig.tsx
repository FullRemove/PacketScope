import React, { useCallback, useEffect, useState } from 'react';
import { BellRing, Plus, Trash2 } from 'lucide-react';
import { apiClient } from '../lib/api';
import { useI18n } from '../i18n/I18nContext';
import type { AlertRuleRecord, RtpJitterAnalysisSummary } from '../types/packetscope';

export function VoipMosAlertConfig({
  analysis,
  refreshSignal,
}: {
  analysis: RtpJitterAnalysisSummary | null;
  refreshSignal: number;
}) {
  const { t } = useI18n();
  const [rules, setRules] = useState<AlertRuleRecord[]>([]);
  const [name, setName] = useState('');
  const [threshold, setThreshold] = useState<number>(3.5);
  const [severity, setSeverity] = useState<'info' | 'warning' | 'critical'>('warning');
  const [windowMinutes, setWindowMinutes] = useState<number>(5);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadRules = useCallback(async () => {
    try {
      const res = await apiClient.request('/api/alert-rules');
      const all: AlertRuleRecord[] = res.items || [];
      setRules(all.filter((r) => r.ruleType === 'voip_mos_below'));
    } catch {
      // ignore initial load failures handled by global state
    }
  }, []);

  useEffect(() => {
    void loadRules();
  }, [loadRules, refreshSignal]);

  const measurableStreams = (analysis?.streams || []).filter((s) => s.points.length > 0);
  const previewThreshold = Number.isFinite(threshold) ? threshold : 3.5;
  const breachedStreamsCount = measurableStreams.filter(
    (s) => s.mosScore < previewThreshold
  ).length;

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);
    try {
      const ruleName = name.trim() || t('protoMosAlertDefaultName');
      const clampedThreshold = Number(Math.min(4.5, Math.max(1.0, threshold)).toFixed(2));
      const res = await apiClient.request('/api/alert-rules', {
        method: 'POST',
        body: JSON.stringify({
          name: ruleName,
          ruleType: 'voip_mos_below',
          threshold: clampedThreshold,
          windowMinutes: Math.max(1, Math.min(1440, Math.round(windowMinutes || 5))),
          severity,
        }),
      });
      setName('');
      await loadRules();
      setFeedback({
        type: 'ok',
        text: t('protoMosAlertCreatedMsg', { triggered: res.alertsTriggered ?? 0 }),
      });
    } catch (err: any) {
      setFeedback({
        type: 'err',
        text: err?.message || 'Unable to save MOS alert rule',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleToggle = async (rule: AlertRuleRecord) => {
    setFeedback(null);
    try {
      await apiClient.request(`/api/alert-rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !Boolean(rule.enabled) }),
      });
      await loadRules();
      setFeedback({ type: 'ok', text: t('protoMosAlertUpdatedMsg') });
    } catch (err: any) {
      setFeedback({ type: 'err', text: err?.message || 'Update failed' });
    }
  };

  const handleThresholdUpdate = async (rule: AlertRuleRecord, nextThreshold: number) => {
    if (!Number.isFinite(nextThreshold) || nextThreshold < 1.0 || nextThreshold > 4.5) return;
    setFeedback(null);
    try {
      await apiClient.request(`/api/alert-rules/${rule.id}`, {
        method: 'PATCH',
        body: JSON.stringify({ threshold: Number(nextThreshold.toFixed(2)) }),
      });
      await loadRules();
      setFeedback({ type: 'ok', text: t('protoMosAlertUpdatedMsg') });
    } catch (err: any) {
      setFeedback({ type: 'err', text: err?.message || 'Update failed' });
    }
  };

  const handleDelete = async (ruleId: string) => {
    setFeedback(null);
    try {
      await apiClient.request(`/api/alert-rules/${ruleId}`, {
        method: 'DELETE',
      });
      await loadRules();
      setFeedback({ type: 'ok', text: t('protoMosAlertUpdatedMsg') });
    } catch (err: any) {
      setFeedback({ type: 'err', text: err?.message || 'Delete failed' });
    }
  };

  const severityLabel = (sev: string) => {
    if (sev === 'critical') return t('alertsSevCrit');
    if (sev === 'warning') return t('alertsSevWarn');
    return t('alertsSevInfo');
  };

  const severityColor = (sev: string) => {
    if (sev === 'critical') return 'text-red-400';
    if (sev === 'warning') return 'text-amber-400';
    return 'text-blue-400';
  };

  return (
    <section className="ps-panel p-5 space-y-4">
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <BellRing className="w-4 h-4 text-blue-400 shrink-0" />
            <h3 className="ps-section-title">
              {t('protoMosAlertTitle')}
            </h3>
          </div>
          <p className="text-xs text-slate-400 mt-1">{t('protoMosAlertSubtitle')}</p>
        </div>

        <p
          className={`text-xs font-mono tabular-nums shrink-0 ${
            breachedStreamsCount > 0 ? 'text-amber-400' : 'text-emerald-400'
          }`}
        >
          {t('protoMosAlertStatusSummary', {
            streams: measurableStreams.length,
            breached: breachedStreamsCount,
            threshold: previewThreshold.toFixed(2),
          })}
        </p>
      </div>

      {/* Create MOS Threshold Alert Rule Form */}
      <form
        onSubmit={handleCreate}
        className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-12 gap-3 items-end border-y border-[var(--ps-border-subtle)] py-4"
      >
        <div className="lg:col-span-4 space-y-1">
          <label
            htmlFor="mos-alert-name"
            className="block text-[11px] font-medium text-slate-400"
          >
            {t('protoMosAlertRuleName')}
          </label>
          <input
            id="mos-alert-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('protoMosAlertDefaultName')}
            className="ps-input w-full px-3 py-2"
          />
        </div>

        <div className="lg:col-span-3 space-y-1">
          <label
            htmlFor="mos-alert-threshold"
            className="block text-[11px] font-medium text-slate-400"
          >
            {t('protoMosAlertThresholdLabel')}
          </label>
          <div className="flex items-center gap-1.5" dir="ltr">
            <input
              id="mos-alert-threshold"
              type="number"
              min={1.0}
              max={4.5}
              step={0.1}
              required
              value={threshold}
              onChange={(e) => setThreshold(Number(e.target.value))}
              className="ps-input w-24 px-3 py-2 font-mono tabular-nums"
            />
            {[3.0, 3.5, 4.0].map((preset) => (
              <button
                key={preset}
                type="button"
                onClick={() => setThreshold(preset)}
                className={`ps-filter-chip px-2 py-2 text-[11px] font-mono ${
                  Math.abs(threshold - preset) < 0.01 ? 'ps-filter-chip-active' : ''
                }`}
              >
                {preset.toFixed(1)}
              </button>
            ))}
          </div>
        </div>

        <div className="lg:col-span-2 space-y-1">
          <label
            htmlFor="mos-alert-severity"
            className="block text-[11px] font-medium text-slate-400"
          >
            {t('alertsColSeverity')}
          </label>
          <select
            id="mos-alert-severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as 'info' | 'warning' | 'critical')}
            className="ps-select w-full px-3 py-2"
          >
            <option value="info">{t('alertsSevInfo')}</option>
            <option value="warning">{t('alertsSevWarn')}</option>
            <option value="critical">{t('alertsSevCrit')}</option>
          </select>
        </div>

        <div className="lg:col-span-1 space-y-1">
          <label
            htmlFor="mos-alert-window"
            className="block text-[11px] font-medium text-slate-400 whitespace-nowrap"
          >
            {t('protoMosAlertWindowLabel')}
          </label>
          <input
            id="mos-alert-window"
            type="number"
            min={1}
            max={1440}
            dir="ltr"
            value={windowMinutes}
            onChange={(e) => setWindowMinutes(Number(e.target.value))}
            className="ps-input w-full px-2.5 py-2 font-mono tabular-nums"
          />
        </div>

        <div className="lg:col-span-2">
          <button
            type="submit"
            disabled={saving}
            className="ps-btn-primary w-full py-2"
          >
            <Plus className="w-3.5 h-3.5 shrink-0" />
            <span>{saving ? t('protoMosAlertSavingBtn') : t('protoMosAlertCreateBtn')}</span>
          </button>
        </div>
      </form>

      {feedback && (
        <p
          className={`text-xs font-medium ${
            feedback.type === 'ok' ? 'text-emerald-400' : 'text-red-400'
          }`}
        >
          {feedback.text}
        </p>
      )}

      {/* Active MOS Alert Rules List */}
      {rules.length === 0 ? (
        <div className="ps-empty-well py-6 px-4">
          {t('protoMosAlertEmpty')}
        </div>
      ) : (
        <div className="divide-y divide-[var(--ps-border-subtle)]">
          {rules.map((rule) => {
            const ruleThreshold = Number(rule.threshold);
            const activeBreaches = measurableStreams.filter(
              (s) => s.mosScore < ruleThreshold
            ).length;
            return (
              <div
                key={rule.id}
                className="py-2.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 text-xs"
              >
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="text-slate-200 font-medium">{rule.name}</span>
                  <span className="font-mono tabular-nums text-slate-400" dir="ltr">
                    {t('protoMosAlertCondition', { threshold: ruleThreshold.toFixed(2) })}
                  </span>
                  <span className={`font-medium ${severityColor(rule.severity)}`}>
                    {severityLabel(rule.severity)}
                  </span>
                  <span className="font-mono tabular-nums text-slate-500" dir="ltr">
                    {rule.windowMinutes}m
                  </span>
                  {activeBreaches > 0 && Boolean(rule.enabled) && (
                    <span className="font-mono tabular-nums text-red-400" dir="ltr">
                      ({activeBreaches} &lt; {ruleThreshold.toFixed(2)})
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <label className="sr-only" htmlFor={`rule-thresh-${rule.id}`}>
                    {t('protoMosAlertThresholdLabel')}
                  </label>
                  <input
                    id={`rule-thresh-${rule.id}`}
                    type="number"
                    min={1.0}
                    max={4.5}
                    step={0.1}
                    dir="ltr"
                    defaultValue={ruleThreshold.toFixed(1)}
                    onBlur={(e) => {
                      const val = Number(e.target.value);
                      if (Number.isFinite(val) && Math.abs(val - ruleThreshold) >= 0.01) {
                        void handleThresholdUpdate(rule, val);
                      }
                    }}
                    className="ps-input w-16 px-2 py-1 font-mono tabular-nums"
                  />
                  <button
                    type="button"
                    onClick={() => void handleToggle(rule)}
                    className={`ps-filter-chip px-2.5 py-1 font-mono text-[11px] ${
                      rule.enabled
                        ? 'bg-emerald-600/15 border-emerald-500/40 text-emerald-400'
                        : ''
                    }`}
                  >
                    {rule.enabled ? t('alertsEnabled') : t('alertsDisabled')}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleDelete(rule.id)}
                    aria-label={`${t('protoMosAlertDeleteBtn')} ${rule.name}`}
                    className="ps-btn-icon hover:text-red-400 hover:border-red-500/40"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}
