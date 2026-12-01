import React, { useCallback, useEffect, useState } from 'react';
import { jsPDF } from 'jspdf';
import { BellRing, Download, FileText, Plus, ShieldAlert, Trash2 } from 'lucide-react';
import { apiClient, formatBytes, formatTimestamp } from '../lib/api';
import { HorizontalDistributionList, TrafficVolumeChart } from '../components/Charts';
import { LanguageSwitcher, useI18n } from '../i18n/I18nContext';
import type { MetadataAnomalyReport } from '../intelligence/anomalyDetector';

export function AlertsView({ refreshSignal }: { refreshSignal: number }) {
  const { t } = useI18n();
  const [alerts, setAlerts] = useState<any[]>([]);
  const [rules, setRules] = useState<any[]>([]);
  const [channels, setChannels] = useState<any[]>([]);
  const [deliveries, setDeliveries] = useState<any[]>([]);
  const [name, setName] = useState('');
  const [ruleType, setRuleType] = useState('traffic_spike');
  const [threshold, setThreshold] = useState(250);
  const [severity, setSeverity] = useState<'info' | 'warning' | 'critical'>('warning');

  const [channelName, setChannelName] = useState('');
  const [channelType, setChannelType] = useState<'slack' | 'teams' | 'webhook' | 'email_webhook'>('slack');
  const [endpointUrl, setEndpointUrl] = useState('');
  const [signingSecret, setSigningSecret] = useState('');
  const [channelMinSeverity, setChannelMinSeverity] = useState<'info' | 'warning' | 'critical'>('warning');
  const [cooldownMinutes, setCooldownMinutes] = useState(15);
  const [channelError, setChannelError] = useState<string | null>(null);
  const [channelMsg, setChannelMsg] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    const [aRes, rRes, cRes, dRes] = await Promise.all([
      apiClient.request('/api/alerts'),
      apiClient.request('/api/alert-rules'),
      apiClient.request('/api/alert-channels').catch(() => ({ items: [] })),
      apiClient.request('/api/alert-deliveries').catch(() => ({ items: [] })),
    ]);
    setAlerts(aRes.items || []);
    setRules(rRes.items || []);
    setChannels(cRes.items || []);
    setDeliveries(dRes.items || []);
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData, refreshSignal]);

  const handleAlertStatus = async (id: string, status: 'acknowledged' | 'resolved') => {
    await apiClient.request(`/api/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    });
    await loadData();
  };

  const handleCreateRule = async (e: React.FormEvent) => {
    e.preventDefault();
    await apiClient.request('/api/alert-rules', {
      method: 'POST',
      body: JSON.stringify({ name: name.trim(), ruleType, threshold: Number(threshold), severity }),
    });
    setName('');
    await loadData();
  };

  const handleToggleRule = async (rule: any) => {
    await apiClient.request(`/api/alert-rules/${rule.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: !rule.enabled }),
    });
    await loadData();
  };

  const handleEnablePreset = async (preset: {
    name: string;
    ruleType:
      | 'sip_failure_spike'
      | 'sip_registration_burst'
      | 'voip_one_way_media'
      | 'port_scan_sweep'
      | 'c2_beaconing'
      | 'dns_high_entropy'
      | 'unusual_asn_shift';
    threshold: number;
    windowMinutes: number;
    severity: 'warning' | 'critical';
  }) => {
    const existing = rules.find((r) => r.ruleType === preset.ruleType);
    if (existing) {
      if (!existing.enabled) {
        await apiClient.request(`/api/alert-rules/${existing.id}`, {
          method: 'PATCH',
          body: JSON.stringify({ enabled: true }),
        });
      }
    } else {
      await apiClient.request('/api/alert-rules', {
        method: 'POST',
        body: JSON.stringify(preset),
      });
    }
    await loadData();
  };

  const handleCreateChannel = async (e: React.FormEvent) => {
    e.preventDefault();
    setChannelError(null);
    setChannelMsg(null);
    try {
      await apiClient.request('/api/alert-channels', {
        method: 'POST',
        body: JSON.stringify({
          name: channelName.trim(),
          channelType,
          endpointUrl: endpointUrl.trim(),
          signingSecret: signingSecret.trim() || undefined,
          minSeverity: channelMinSeverity,
          cooldownMinutes: Number(cooldownMinutes),
        }),
      });
      setChannelName('');
      setEndpointUrl('');
      setSigningSecret('');
      await loadData();
    } catch (err: any) {
      setChannelError(err.message || 'Failed to add external alert channel');
    }
  };

  const handleToggleChannel = async (ch: any) => {
    await apiClient.request(`/api/alert-channels/${ch.id}`, {
      method: 'PATCH',
      body: JSON.stringify({ enabled: !ch.enabled }),
    });
    await loadData();
  };

  const handleTestChannel = async (ch: any) => {
    setChannelError(null);
    setChannelMsg(null);
    try {
      const res = await apiClient.request<{ dispatched: number; failed: number }>(`/api/alert-channels/${ch.id}/test`, {
        method: 'POST',
      });
      setChannelMsg(`${ch.name}: ${res.dispatched} sent, ${res.failed} failed`);
      await loadData();
    } catch (err: any) {
      setChannelError(err.message || 'Test dispatch failed');
    }
  };

  const handleDeleteChannel = async (id: string) => {
    await apiClient.request(`/api/alert-channels/${id}`, { method: 'DELETE' });
    await loadData();
  };

  const severityLabel = (sev: string) => {
    if (sev === 'critical') return t('alertsSevCrit');
    if (sev === 'warning') return t('alertsSevWarn');
    return t('alertsSevInfo');
  };

  const statusLabel = (st: string) => {
    if (st === 'acknowledged') return t('alertsStatusAck');
    if (st === 'resolved') return t('alertsStatusResolved');
    return t('alertsStatusOpen');
  };

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('alertsTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('alertsSubtitle')}
          </p>
        </div>
      </div>

      <div className="ps-panel p-5 overflow-x-auto">
        <h3 className="ps-section-title mb-3">{t('alertsFeedTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-3 font-medium text-start">{t('alertsColTriggered')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('alertsColSeverity')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('alertsColTitleDetails')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('alertsColStatus')}</th>
              <th className="py-2.5 ps-3 font-medium text-end">{t('sensorsColActions')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {alerts.length === 0 ? (
              <tr><td colSpan={5} className="py-8 text-center text-slate-500">{t('alertsNone')}</td></tr>
            ) : (
              alerts.map((a) => (
                <tr key={a.id} className="ps-tr">
                  <td className="py-2.5 pe-3 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">{formatTimestamp(a.triggeredAt)}</td>
                  <td className="py-2.5 px-3 font-mono">
                    <span className={a.severity === 'critical' ? 'text-red-400' : a.severity === 'warning' ? 'text-amber-400' : 'text-blue-400'}>
                      {severityLabel(a.severity)}
                    </span>
                  </td>
                  <td className="py-2.5 px-3">
                    <p className="text-slate-200 font-medium">{a.title}</p>
                    <p className="text-slate-400 mt-0.5">{a.description}</p>
                  </td>
                  <td className="py-2.5 px-3 font-mono text-slate-300">{statusLabel(a.status)}</td>
                  <td className="py-2.5 ps-3 text-end whitespace-nowrap">
                    {a.status === 'open' && (
                      <button
                        type="button"
                        onClick={() => void handleAlertStatus(a.id, 'acknowledged')}
                        className="ps-btn-ghost px-2.5 py-1 me-1.5"
                      >
                        {t('alertsAcknowledge')}
                      </button>
                    )}
                    {a.status !== 'resolved' && (
                      <button
                        type="button"
                        onClick={() => void handleAlertStatus(a.id, 'resolved')}
                        className="px-2.5 py-1 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-600/30 transition-colors"
                      >
                        {t('alertsResolve')}
                      </button>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <div
        className="ps-panel p-5 space-y-3"
        data-testid="voip-policy-presets"
      >
        <div>
          <h3 className="ps-section-title">
            {t('alertsVoipPresetsTitle')}
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('alertsVoipPresetsDesc')}</p>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {(
            [
              {
                name: 'SIP Brute-Force / Failure Flood',
                label: t('alertsCondSipFailSpike'),
                ruleType: 'sip_failure_spike' as const,
                threshold: 10,
                windowMinutes: 5,
                severity: 'critical' as const,
              },
              {
                name: 'SIP Registration Flood Guard',
                label: t('alertsCondSipRegBurst'),
                ruleType: 'sip_registration_burst' as const,
                threshold: 15,
                windowMinutes: 5,
                severity: 'warning' as const,
              },
              {
                name: 'One-Way Audio / NAT Firewall Check',
                label: t('alertsCondVoipOneWay'),
                ruleType: 'voip_one_way_media' as const,
                threshold: 1,
                windowMinutes: 10,
                severity: 'warning' as const,
              },
            ] as const
          ).map((preset) => {
            const activeRule = rules.find((r) => r.ruleType === preset.ruleType && r.enabled);
            return (
              <div
                key={preset.ruleType}
                className="ps-panel-muted p-3.5 flex flex-col justify-between gap-2.5"
              >
                <div>
                  <p className="text-xs font-medium text-slate-200">{preset.label}</p>
                  <p className="font-mono text-[11px] text-slate-400 mt-1 text-start">
                    <span dir="ltr" className="inline-block">
                      {`>= ${preset.threshold} / ${preset.windowMinutes}m`}
                    </span>{' '}
                    · {severityLabel(preset.severity)}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={Boolean(activeRule)}
                  onClick={() =>
                    void handleEnablePreset({
                      name: preset.name,
                      ruleType: preset.ruleType,
                      threshold: preset.threshold,
                      windowMinutes: preset.windowMinutes,
                      severity: preset.severity,
                    })
                  }
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors self-start focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 ${
                    activeRule
                      ? 'bg-emerald-600/15 border-emerald-500/40 text-emerald-400 cursor-default'
                      : 'bg-blue-600/20 hover:bg-blue-600/30 border-blue-500/40 text-blue-300'
                  }`}
                >
                  {activeRule ? t('alertsPresetActiveLabel') : t('alertsPresetEnableBtn')}
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* Metadata Anomaly & Threat Detection Presets */}
      <div
        className="ps-panel p-5 space-y-3"
        data-testid="anomaly-policy-presets"
      >
        <div>
          <h3 className="ps-section-title flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <span>{t('alertsAnomalyPresetsTitle')}</span>
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('alertsAnomalyPresetsDesc')}</p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          {(
            [
              {
                name: 'Port / SYN Scan Sweep',
                label: t('alertsCondPortScan'),
                ruleType: 'port_scan_sweep' as const,
                threshold: 12,
                windowMinutes: 15,
                severity: 'critical' as const,
              },
              {
                name: 'Periodic C2 Beaconing',
                label: t('alertsCondC2Beacon'),
                ruleType: 'c2_beaconing' as const,
                threshold: 6,
                windowMinutes: 60,
                severity: 'critical' as const,
              },
              {
                name: 'High-Entropy DNS Burst',
                label: t('alertsCondDnsEntropy'),
                ruleType: 'dns_high_entropy' as const,
                threshold: 3,
                windowMinutes: 30,
                severity: 'warning' as const,
              },
              {
                name: 'Unusual Outbound ASN Shift',
                label: t('alertsCondAsnShift'),
                ruleType: 'unusual_asn_shift' as const,
                threshold: 1,
                windowMinutes: 60,
                severity: 'warning' as const,
              },
            ] as const
          ).map((preset) => {
            const activeRule = rules.find((r) => r.ruleType === preset.ruleType && r.enabled);
            return (
              <div
                key={preset.ruleType}
                className="ps-panel-muted p-3.5 flex flex-col justify-between gap-2.5"
              >
                <div>
                  <p className="text-xs font-medium text-slate-200">{preset.label}</p>
                  <p className="font-mono text-[11px] text-slate-400 mt-1 text-start">
                    <span dir="ltr" className="inline-block">
                      {`>= ${preset.threshold} / ${preset.windowMinutes}m`}
                    </span>{' '}
                    · {severityLabel(preset.severity)}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={Boolean(activeRule)}
                  onClick={() =>
                    void handleEnablePreset({
                      name: preset.name,
                      ruleType: preset.ruleType,
                      threshold: preset.threshold,
                      windowMinutes: preset.windowMinutes,
                      severity: preset.severity,
                    })
                  }
                  className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors self-start focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 ${
                    activeRule
                      ? 'bg-emerald-600/15 border-emerald-500/40 text-emerald-400 cursor-default'
                      : 'bg-blue-600/20 hover:bg-blue-600/30 border-blue-500/40 text-blue-300'
                  }`}
                >
                  {activeRule ? t('alertsPresetActiveLabel') : t('alertsPresetEnableBtn')}
                </button>
              </div>
            );
          })}
        </div>
      </div>

      <form onSubmit={handleCreateRule} className="ps-panel p-5 space-y-3">
        <h3 className="ps-section-title">{t('alertsCreateRuleTitle')}</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          <input
            type="text"
            required
            aria-label={t('alertsRuleNamePlaceholder')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('alertsRuleNamePlaceholder')}
            className="ps-input px-3 py-2"
          />
          <select
            aria-label={t('alertsCreateRuleTitle')}
            value={ruleType}
            onChange={(e) => setRuleType(e.target.value)}
            className="ps-select px-3 py-2"
          >
            <option value="traffic_spike">{t('alertsCondSpike')}</option>
            <option value="dns_burst">{t('alertsCondDns')}</option>
            <option value="new_public_endpoint">{t('alertsCondNewIp')}</option>
            <option value="voip_mos_below">{t('alertsCondMosBelow')}</option>
            <option value="sip_failure_spike">{t('alertsCondSipFailSpike')}</option>
            <option value="sip_registration_burst">{t('alertsCondSipRegBurst')}</option>
            <option value="voip_one_way_media">{t('alertsCondVoipOneWay')}</option>
            <option value="port_scan_sweep">{t('alertsCondPortScan')}</option>
            <option value="c2_beaconing">{t('alertsCondC2Beacon')}</option>
            <option value="dns_high_entropy">{t('alertsCondDnsEntropy')}</option>
            <option value="unusual_asn_shift">{t('alertsCondAsnShift')}</option>
            <option value="sensor_offline">{t('alertsCondOffline')}</option>
            <option value="agent_failure">{t('alertsCondFailure')}</option>
            <option value="ingestion_failure">{t('alertsCondIngestFail')}</option>
            <option value="connection_volume">{t('alertsCondVolume')}</option>
          </select>
          <input
            type="number"
            min={1}
            max={ruleType === 'voip_mos_below' ? 4.5 : undefined}
            step={ruleType === 'voip_mos_below' ? '0.1' : '1'}
            required
            dir="ltr"
            aria-label="Threshold"
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            className="ps-input px-3 py-2 font-mono"
          />
          <select
            aria-label={t('alertsColSeverity')}
            value={severity}
            onChange={(e) => setSeverity(e.target.value as any)}
            className="ps-select px-3 py-2"
          >
            <option value="info">{t('alertsSevInfo')}</option>
            <option value="warning">{t('alertsSevWarn')}</option>
            <option value="critical">{t('alertsSevCrit')}</option>
          </select>
          <button
            type="submit"
            className="ps-btn-primary"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{t('alertsAddRuleBtn')}</span>
          </button>
        </div>

        <div className="pt-3 border-t border-[var(--ps-border-subtle)] divide-y divide-[var(--ps-border-subtle)]">
          {rules.map((r) => (
            <div key={r.id} className="py-2 flex items-center justify-between text-xs gap-2">
              <div>
                <span className="text-slate-200 font-medium">{r.name}</span>
                <span className="text-slate-500 ms-2 font-mono" dir="ltr">
                  {r.ruleType === 'voip_mos_below'
                    ? `${r.ruleType} < ${Number(r.threshold).toFixed(2)}`
                    : `${r.ruleType} ≥ ${r.threshold}`}{' '}
                  · {severityLabel(r.severity)}
                </span>
              </div>
              <button
                type="button"
                onClick={() => void handleToggleRule(r)}
                className={`px-2.5 py-1 rounded-md border font-mono shrink-0 transition-colors ${
                  r.enabled
                    ? 'bg-emerald-600/15 border-emerald-500/40 text-emerald-400'
                    : 'bg-[var(--ps-bg-canvas)] border-[var(--ps-border-subtle)] text-slate-400'
                }`}
              >
                {r.enabled ? t('alertsEnabled') : t('alertsDisabled')}
              </button>
            </div>
          ))}
        </div>
      </form>

      {/* External Alert Delivery Channels */}
      <div className="ps-panel p-5 space-y-4" data-testid="external-alert-channels">
        <div>
          <h3 className="ps-section-title flex items-center gap-2">
            <BellRing className="w-4 h-4 text-blue-400" />
            <span>{t('alertsChannelsTitle')}</span>
          </h3>
          <p className="text-xs text-slate-400 mt-1">{t('alertsChannelsDesc')}</p>
        </div>

        {channelError && <p className="text-xs text-red-400">{channelError}</p>}
        {channelMsg && <p className="text-xs text-emerald-400 font-mono" dir="ltr">{channelMsg}</p>}

        <form onSubmit={handleCreateChannel} className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-12 gap-3 items-center">
          <input
            type="text"
            required
            aria-label={t('alertsChannelNamePlaceholder')}
            value={channelName}
            onChange={(e) => setChannelName(e.target.value)}
            placeholder={t('alertsChannelNamePlaceholder')}
            className="ps-input lg:col-span-3 px-3 py-2"
          />
          <select
            aria-label="Channel Type"
            value={channelType}
            onChange={(e) => setChannelType(e.target.value as any)}
            className="ps-select lg:col-span-2 px-3 py-2"
          >
            <option value="slack">Slack Webhook</option>
            <option value="teams">Microsoft Teams</option>
            <option value="webhook">Signed Webhook</option>
            <option value="email_webhook">Email Relay Webhook</option>
          </select>
          <input
            type="url"
            required
            dir="ltr"
            aria-label={t('alertsChannelUrlPlaceholder')}
            value={endpointUrl}
            onChange={(e) => setEndpointUrl(e.target.value)}
            placeholder={t('alertsChannelUrlPlaceholder')}
            className="ps-input md:col-span-2 lg:col-span-3 px-3 py-2 font-mono"
          />
          <input
            type="password"
            dir="ltr"
            aria-label={t('alertsChannelSecretPlaceholder')}
            value={signingSecret}
            onChange={(e) => setSigningSecret(e.target.value)}
            placeholder={t('alertsChannelSecretPlaceholder')}
            className="ps-input lg:col-span-2 px-3 py-2 font-mono"
          />
          <div className="flex gap-2 lg:col-span-2">
            <select
              aria-label={t('alertsColSeverity')}
              value={channelMinSeverity}
              onChange={(e) => setChannelMinSeverity(e.target.value as any)}
              className="ps-select px-2.5 py-2 flex-1 min-w-[96px]"
            >
              <option value="info">{t('alertsSevInfo')}</option>
              <option value="warning">{t('alertsSevWarn')}</option>
              <option value="critical">{t('alertsSevCrit')}</option>
            </select>
            <input
              type="number"
              min={1}
              max={1440}
              dir="ltr"
              aria-label="Cooldown Minutes"
              value={cooldownMinutes}
              onChange={(e) => setCooldownMinutes(Number(e.target.value))}
              className="ps-input w-20 px-2.5 py-2 font-mono"
              title="Cooldown (minutes)"
            />
          </div>
          <div className="md:col-span-2 lg:col-span-12 flex justify-end">
            <button type="submit" className="ps-btn-primary">
              <Plus className="w-3.5 h-3.5" />
              <span>{t('alertsChannelAddBtn')}</span>
            </button>
          </div>
        </form>

        <div className="overflow-x-auto">
          <table className="w-full text-start text-xs border-collapse">
            <thead>
              <tr className="ps-table-head">
                <th className="py-2 pe-3 font-medium text-start">{t('invColName')}</th>
                <th className="py-2 px-3 font-medium text-start">Type</th>
                <th className="py-2 px-3 font-medium text-start">Endpoint</th>
                <th className="py-2 px-3 font-medium text-start">{t('alertsColSeverity')}</th>
                <th className="py-2 px-3 font-medium text-start">{t('alertsColStatus')}</th>
                <th className="py-2 ps-3 font-medium text-end">{t('sensorsColActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--ps-border-subtle)]">
              {channels.length === 0 ? (
                <tr><td colSpan={6} className="py-6 text-center text-slate-500">{t('alertsNoChannels')}</td></tr>
              ) : (
                channels.map((ch) => (
                  <tr key={ch.id} className="ps-tr">
                    <td className="py-2.5 pe-3 text-slate-200 font-medium">{ch.name}</td>
                    <td className="py-2.5 px-3 font-mono text-blue-400" dir="ltr">
                      {ch.channelType} · {ch.hasSigningSecret ? 'HMAC' : 'Std'}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-400 max-w-[220px] truncate" dir="ltr">{ch.endpointUrl}</td>
                    <td className="py-2.5 px-3 font-mono text-slate-300" dir="ltr">
                      {ch.minSeverity} · {ch.cooldownMinutes}m
                    </td>
                    <td className="py-2.5 px-3 font-mono text-slate-400" dir="ltr">{ch.lastStatus || (ch.enabled ? 'ready' : 'paused')}</td>
                    <td className="py-2.5 ps-3 text-end whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => void handleTestChannel(ch)}
                          className="ps-btn-ghost px-2.5 py-1"
                        >
                          {t('alertsChannelTestBtn')}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleToggleChannel(ch)}
                          className={`px-2.5 py-1 rounded-md border font-mono ${
                            ch.enabled
                              ? 'bg-emerald-600/15 border-emerald-500/40 text-emerald-400'
                              : 'bg-[var(--ps-bg-canvas)] border-[var(--ps-border-subtle)] text-slate-400'
                          }`}
                        >
                          {ch.enabled ? t('alertsEnabled') : t('alertsDisabled')}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteChannel(ch.id)}
                          aria-label={`${t('alertsChannelDelBtn')} ${ch.name}`}
                          className="ps-btn-icon hover:text-red-400"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <div className="pt-2 border-t border-[var(--ps-border-subtle)]">
          <h4 className="text-xs font-medium text-slate-300 mb-2">{t('alertsDeliveriesTitle')}</h4>
          {deliveries.length === 0 ? (
            <p className="text-xs text-slate-500">{t('alertsNoDeliveries')}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-start text-[11px] border-collapse">
                <thead>
                  <tr className="ps-table-head">
                    <th className="py-1.5 pe-2 font-medium text-start">{t('colTime')}</th>
                    <th className="py-1.5 px-2 font-medium text-start">{t('invColName')}</th>
                    <th className="py-1.5 px-2 font-medium text-start">{t('alertsColStatus')}</th>
                    <th className="py-1.5 ps-2 font-medium text-start">HTTP / Info</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--ps-border-subtle)] font-mono" dir="ltr">
                  {deliveries.slice(0, 10).map((d) => (
                    <tr key={d.id} className="ps-tr">
                      <td className="py-1.5 pe-2 text-slate-400 whitespace-nowrap">{formatTimestamp(d.deliveredAt)}</td>
                      <td className="py-1.5 px-2 text-slate-200">{d.channelName}</td>
                      <td className={`py-1.5 px-2 ${d.status === 'sent' ? 'text-emerald-400' : d.status === 'suppressed_cooldown' ? 'text-amber-400' : 'text-red-400'}`}>
                        {d.status}
                      </td>
                      <td className="py-1.5 ps-2 text-slate-400 truncate max-w-[260px]">
                        {d.httpStatus ? `HTTP ${d.httpStatus}` : d.errorMessage || d.dedupKey}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function AnalyticsView({ refreshSignal }: { refreshSignal: number }) {
  const { t } = useI18n();
  const [data, setData] = useState<any>(null);
  const [anomalies, setAnomalies] = useState<MetadataAnomalyReport | null>(null);

  useEffect(() => {
    void Promise.all([
      apiClient.request('/api/analytics'),
      apiClient.request<MetadataAnomalyReport>('/api/analytics/anomalies?windowMinutes=120').catch(() => null),
    ]).then(([analyticsRes, anomalyRes]) => {
      setData(analyticsRes);
      setAnomalies(anomalyRes);
    });
  }, [refreshSignal]);

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('analyticsTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('analyticsSubtitle')}
          </p>
        </div>
      </div>

      {/* Metadata Anomaly & Threat Findings */}
      <section className="ps-panel p-5 space-y-4" data-testid="analytics-anomalies-panel">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="ps-section-title flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-amber-400" />
              <span>{t('analyticsAnomaliesTitle')}</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">{t('analyticsAnomaliesSubtitle')}</p>
          </div>
          <span className="font-mono text-xs text-amber-400" dir="ltr">
            {anomalies?.totalFindings ?? 0} findings
          </span>
        </div>

        <div className="ps-metric-strip grid-cols-2 lg:grid-cols-4">
          <div>
            <p className="text-[11px] text-slate-400">{t('alertsCondPortScan')}</p>
            <p className="font-mono tabular-nums text-lg font-semibold text-red-400 mt-0.5" dir="ltr">
              {anomalies?.portScans?.length ?? 0}
            </p>
          </div>
          <div>
            <p className="text-[11px] text-slate-400">{t('alertsCondC2Beacon')}</p>
            <p className="font-mono tabular-nums text-lg font-semibold text-amber-400 mt-0.5" dir="ltr">
              {anomalies?.beaconing?.length ?? 0}
            </p>
          </div>
          <div>
            <p className="text-[11px] text-slate-400">{t('alertsCondDnsEntropy')}</p>
            <p className="font-mono tabular-nums text-lg font-semibold text-cyan-400 mt-0.5" dir="ltr">
              {anomalies?.highEntropyDns?.length ?? 0}
            </p>
          </div>
          <div>
            <p className="text-[11px] text-slate-400">{t('alertsCondAsnShift')}</p>
            <p className="font-mono tabular-nums text-lg font-semibold text-blue-400 mt-0.5" dir="ltr">
              {anomalies?.unusualAsns?.length ?? 0}
            </p>
          </div>
        </div>

        {!anomalies || anomalies.totalFindings === 0 ? (
          <div className="ps-empty-well py-6 px-4">{t('analyticsAnomaliesEmpty')}</div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
            {anomalies.portScans.length > 0 && (
              <div className="ps-panel-muted p-3.5 space-y-2">
                <p className="font-semibold text-red-400">{t('alertsCondPortScan')}</p>
                {anomalies.portScans.map((ps, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-300 flex justify-between gap-2" dir="ltr">
                    <span>{ps.srcIp} → {ps.dstIp}</span>
                    <span className="text-red-300">{ps.distinctPorts} ports ({ps.samplePorts.slice(0, 4).join(',')})</span>
                  </div>
                ))}
              </div>
            )}

            {anomalies.beaconing.length > 0 && (
              <div className="ps-panel-muted p-3.5 space-y-2">
                <p className="font-semibold text-amber-400">{t('alertsCondC2Beacon')}</p>
                {anomalies.beaconing.map((b, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-300 flex justify-between gap-2" dir="ltr">
                    <span>{b.srcIp} → {b.dstIp}:{b.dstPort ?? 0}</span>
                    <span className="text-amber-300">{b.meanIntervalSec}s ({b.regularityPct}% reg)</span>
                  </div>
                ))}
              </div>
            )}

            {anomalies.highEntropyDns.length > 0 && (
              <div className="ps-panel-muted p-3.5 space-y-2">
                <p className="font-semibold text-cyan-400">{t('alertsCondDnsEntropy')}</p>
                {anomalies.highEntropyDns.map((d, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-300 flex justify-between gap-2" dir="ltr">
                    <span className="truncate">{d.domain}</span>
                    <span className="text-cyan-300 shrink-0">{d.entropyBits} bits ({d.queryCount}x)</span>
                  </div>
                ))}
              </div>
            )}

            {anomalies.unusualAsns.length > 0 && (
              <div className="ps-panel-muted p-3.5 space-y-2">
                <p className="font-semibold text-blue-400">{t('alertsCondAsnShift')}</p>
                {anomalies.unusualAsns.map((u, i) => (
                  <div key={i} className="font-mono text-[11px] text-slate-300 flex justify-between gap-2" dir="ltr">
                    <span>{u.dstIp} ({u.countryCode || '—'} · {u.asn || '—'})</span>
                    <span className="text-blue-300">{u.packetCount} pkts</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      <div className="ps-panel p-5">
        <h3 className="ps-section-title mb-4">{t('analyticsVolTitle')}</h3>
        <TrafficVolumeChart data={data?.volumeOverTime || []} />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-3">{t('analyticsBySensor')}</h3>
          <HorizontalDistributionList
            items={(data?.bySensor || []).map((s: any) => ({
              name: s.name,
              count: s.packets,
              secondary: formatBytes(s.bytes),
            }))}
            accent="blue"
          />
        </div>
        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-3">{t('analyticsByProto')}</h3>
          <HorizontalDistributionList
            items={(data?.byProtocol || []).map((p: any) => ({
              name: p.protocol,
              count: p.packets,
              secondary: formatBytes(p.bytes),
            }))}
            accent="blue"
          />
        </div>
        <div className="ps-panel p-5">
          <h3 className="ps-section-title mb-3">{t('analyticsByApp')}</h3>
          <HorizontalDistributionList
            items={(data?.byApplication || []).map((a: any) => ({
              name: a.appName,
              count: a.packets,
              secondary: formatBytes(a.bytes),
            }))}
            accent="green"
          />
        </div>
      </div>
    </div>
  );
}

export function ReportsView({ refreshSignal }: { refreshSignal: number }) {
  const { t } = useI18n();
  const [reports, setReports] = useState<any[]>([]);
  const [reportType, setReportType] = useState('daily');
  const [title, setTitle] = useState('');
  const [loading, setLoading] = useState(false);

  const loadReports = useCallback(async () => {
    const res = await apiClient.request('/api/reports');
    setReports(res.items || []);
  }, []);

  useEffect(() => {
    void loadReports();
  }, [loadReports, refreshSignal]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    try {
      await apiClient.request('/api/reports/generate', {
        method: 'POST',
        body: JSON.stringify({ reportType, title: title.trim() || undefined }),
      });
      setTitle('');
      await loadReports();
    } finally {
      setLoading(false);
    }
  };

  const exportCsv = (report: any) => {
    const s = report.summary || {};
    const lines = [
      'Section,Key,Value',
      `Overview,Title,"${report.title}"`,
      `Overview,Period,"${report.periodStart} to ${report.periodEnd}"`,
      `Overview,Total Packets,${s.totalPackets ?? 0}`,
      `Overview,Total Bytes,${s.totalBytes ?? 0}`,
      `Overview,Unique Source IPs,${s.uniqueSrcIps ?? 0}`,
      `Overview,Unique Destination IPs,${s.uniqueDstIps ?? 0}`,
      ...(s.topProtocols || []).map((p: any) => `Protocol,"${p.name}",${p.count}`),
      ...(s.topApps || []).map((a: any) => `Application,"${a.name}",${a.count}`),
      ...(s.stunCounts || []).map((st: any) => `STUN/TURN,"${st.category}",${st.count}`),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.id}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const exportPdf = (report: any) => {
    const doc = new jsPDF();
    const s = report.summary || {};
    const asciiTitle = String(report.title || 'PacketScope Report').replace(/[^\x20-\x7E]/g, '') || 'PacketScope Report';
    doc.setFontSize(16);
    doc.text(asciiTitle, 14, 20);
    doc.setFontSize(10);
    doc.text(`Type: ${report.reportType.toUpperCase()} | Generated: ${report.createdAt}`, 14, 28);
    doc.text(`Period: ${report.periodStart} to ${report.periodEnd}`, 14, 34);
    doc.text(`Total Packets: ${s.totalPackets ?? 0} | Total Bytes: ${formatBytes(s.totalBytes ?? 0)}`, 14, 44);
    doc.text(`Unique Source IPs: ${s.uniqueSrcIps ?? 0} | Unique Destination IPs: ${s.uniqueDstIps ?? 0}`, 14, 50);

    let y = 62;
    doc.setFontSize(12);
    doc.text('Top Protocols', 14, y);
    y += 6;
    doc.setFontSize(10);
    for (const p of (s.topProtocols || []).slice(0, 8)) {
      doc.text(`- ${p.name}: ${p.count} packets`, 16, y);
      y += 5;
    }

    y += 6;
    doc.setFontSize(12);
    doc.text('Top Applications', 14, y);
    y += 6;
    doc.setFontSize(10);
    for (const a of (s.topApps || []).slice(0, 8)) {
      doc.text(`- ${a.name}: ${a.count} packets`, 16, y);
      y += 5;
    }

    doc.save(`${report.id}.pdf`);
  };

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('reportsTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('reportsSubtitle')}
          </p>
        </div>
      </div>

      <form onSubmit={handleGenerate} className="ps-panel p-5 grid grid-cols-1 md:grid-cols-4 gap-3">
        <select
          aria-label={t('reportsTitle')}
          value={reportType}
          onChange={(e) => setReportType(e.target.value)}
          className="ps-select px-3 py-2"
        >
          <option value="daily">{t('reportsDaily')}</option>
          <option value="weekly">{t('reportsWeekly')}</option>
          <option value="monthly">{t('reportsMonthly')}</option>
          <option value="application">{t('reportsApplication')}</option>
          <option value="protocol">{t('reportsProtocol')}</option>
          <option value="sensor_health">{t('reportsSensorHealth')}</option>
          <option value="stun_turn">{t('reportsStunTurn')}</option>
        </select>
        <input
          type="text"
          aria-label={t('reportsTitlePlaceholder')}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          placeholder={t('reportsTitlePlaceholder')}
          className="ps-input md:col-span-2 px-3 py-2"
        />
        <button
          type="submit"
          disabled={loading}
          className="ps-btn-primary"
        >
          {loading ? t('reportsGeneratingBtn') : t('reportsGenerateBtn')}
        </button>
      </form>

      <div className="space-y-3">
        {reports.length === 0 ? (
          <div className="ps-panel p-8 text-center text-xs text-slate-500">
            {t('reportsEmpty')}
          </div>
        ) : (
          reports.map((r) => (
            <div key={r.id} className="ps-panel p-5 flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="ps-section-title">{r.title}</h3>
                <p className="text-xs text-slate-400 mt-1 font-mono tabular-nums" dir="ltr">
                  {r.reportType.toUpperCase()} · {r.summary?.totalPackets ?? 0} {t('commonPacketsUnit')} · {formatBytes(r.summary?.totalBytes ?? 0)} · {formatTimestamp(r.createdAt)}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => exportCsv(r)}
                  className="ps-btn-secondary"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>CSV</span>
                </button>
                <button
                  type="button"
                  onClick={() => exportPdf(r)}
                  className="ps-btn-primary"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>PDF</span>
                </button>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function SettingsView() {
  const { t } = useI18n();
  const [note, setNote] = useState('');
  const [geoipEnabled, setGeoipEnabled] = useState(true);
  const [packetDays, setPacketDays] = useState(30);
  const [flowsDays, setFlowsDays] = useState(90);
  const [stunDays, setStunDays] = useState(60);
  const [lastPrunedAt, setLastPrunedAt] = useState<string | null>(null);
  const [lastPrunedRows, setLastPrunedRows] = useState<number>(0);
  const [runningPrune, setRunningPrune] = useState(false);
  const [pruneMsg, setPruneMsg] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    void apiClient.request('/api/settings').then((res) => {
      if (res.settings) {
        setNote(res.settings.monitoring_authorization_note || '');
        setGeoipEnabled(Boolean(res.settings.geoip_enabled));
      }
      if (res.retention) {
        setPacketDays(res.retention.packet_events_days);
        setFlowsDays(res.retention.flows_days);
        setStunDays(res.retention.stun_events_days);
        setLastPrunedAt(res.retention.last_pruned_at || null);
        setLastPrunedRows(Number(res.retention.last_pruned_rows || 0));
      }
    });
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedMsg(null);
    await apiClient.request('/api/settings', {
      method: 'PATCH',
      body: JSON.stringify({
        monitoringAuthorizationNote: note,
        geoipEnabled,
        packetEventsDays: Number(packetDays),
        flowsDays: Number(flowsDays),
        stunEventsDays: Number(stunDays),
      }),
    });
    setSavedMsg(t('settingsSavedMsg'));
  };

  const handleRunRetentionNow = async () => {
    setRunningPrune(true);
    setPruneMsg(null);
    try {
      const res = await apiClient.request<{
        deletedPackets: number;
        deletedFlows: number;
        deletedStunEvents: number;
        deletedAuditLogs: number;
        totalDeleted: number;
        executedAt: string;
      }>('/api/settings/retention/run', { method: 'POST' });
      setLastPrunedAt(res.executedAt);
      setLastPrunedRows(res.totalDeleted);
      setPruneMsg(
        `Pruned ${res.totalDeleted} expired row(s) (${res.deletedPackets} packets · ${res.deletedFlows} flows · ${res.deletedStunEvents} stun)`
      );
    } finally {
      setRunningPrune(false);
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('settingsTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('settingsSubtitle')}
          </p>
        </div>
      </div>

      <div className="ps-panel p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-xs font-medium text-slate-200">{t('settingsLangLabel')}</p>
          <p className="text-[11px] text-slate-400 mt-0.5">English (LTR) · کوردی سۆرانی (RTL) · العربية (RTL)</p>
        </div>
        <LanguageSwitcher />
      </div>

      <form onSubmit={handleSave} className="ps-panel p-6 space-y-4">
        {savedMsg && <p className="text-xs text-emerald-400 font-medium">{savedMsg}</p>}
        <div>
          <label htmlFor="auth-note" className="block text-xs font-medium text-slate-300 mb-1.5">
            {t('settingsAuthNoteLabel')}
          </label>
          <textarea
            id="auth-note"
            dir="auto"
            rows={3}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            className="ps-textarea w-full px-3 py-2"
          />
        </div>

        <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
          <input
            type="checkbox"
            checked={geoipEnabled}
            onChange={(e) => setGeoipEnabled(e.target.checked)}
            className="rounded border-slate-700 bg-[var(--ps-bg-canvas)] text-blue-600 focus-visible:ring-2 focus-visible:ring-blue-500"
          />
          <span>{t('settingsGeoipLabel')}</span>
        </label>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
          <div>
            <label htmlFor="ret-packets" className="block text-xs text-slate-400 mb-1">{t('settingsRetPackets')}</label>
            <input
              id="ret-packets"
              type="number"
              min={1}
              dir="ltr"
              value={packetDays}
              onChange={(e) => setPacketDays(Number(e.target.value))}
              className="ps-input w-full px-3 py-2 font-mono tabular-nums"
            />
          </div>
          <div>
            <label htmlFor="ret-flows" className="block text-xs text-slate-400 mb-1">{t('settingsRetFlows')}</label>
            <input
              id="ret-flows"
              type="number"
              min={1}
              dir="ltr"
              value={flowsDays}
              onChange={(e) => setFlowsDays(Number(e.target.value))}
              className="ps-input w-full px-3 py-2 font-mono tabular-nums"
            />
          </div>
          <div>
            <label htmlFor="ret-stun" className="block text-xs text-slate-400 mb-1">{t('settingsRetStun')}</label>
            <input
              id="ret-stun"
              type="number"
              min={1}
              dir="ltr"
              value={stunDays}
              onChange={(e) => setStunDays(Number(e.target.value))}
              className="ps-input w-full px-3 py-2 font-mono tabular-nums"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-[var(--ps-border-subtle)]">
          <div className="text-[11px] text-slate-400 font-mono" dir="ltr">
            {t('settingsRetLastPruned')}: {lastPrunedAt ? `${formatTimestamp(lastPrunedAt)} (${lastPrunedRows} rows)` : t('commonNever')}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={runningPrune}
              onClick={() => void handleRunRetentionNow()}
              data-testid="run-retention-prune-btn"
              className="ps-btn-secondary"
            >
              {runningPrune ? t('settingsRetRunningBtn') : t('settingsRetRunNowBtn')}
            </button>
            <button type="submit" className="ps-btn-primary">
              {t('settingsSaveBtn')}
            </button>
          </div>
        </div>
        {pruneMsg && <p className="text-xs text-emerald-400 font-mono" dir="ltr">{pruneMsg}</p>}
      </form>
    </div>
  );
}

export function AdministrationView({ orgId }: { orgId: string }) {
  const { t } = useI18n();
  const [members, setMembers] = useState<any[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<'admin' | 'analyst' | 'viewer'>('analyst');
  const [msg, setMsg] = useState<string | null>(null);

  const loadAdmin = useCallback(async () => {
    const mRes = await apiClient.request('/api/members');
    setMembers(mRes.items || []);
    try {
      const aRes = await apiClient.request('/api/audit-logs');
      setAuditLogs(aRes.items || []);
    } catch {
      setAuditLogs([]);
    }
  }, []);

  useEffect(() => {
    void loadAdmin();
  }, [loadAdmin, orgId]);

  const handleAssignMember = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await apiClient.request('/api/members', {
        method: 'POST',
        body: JSON.stringify({ email: inviteEmail.trim(), role: inviteRole }),
      });
      setInviteEmail('');
      setMsg(t('adminAssignedMsg'));
      await loadAdmin();
    } catch (err: any) {
      setMsg(err.message || 'Failed to assign member');
    }
  };

  const roleLabel = (r: string) => {
    if (r === 'admin') return t('adminRoleAdmin');
    if (r === 'analyst') return t('adminRoleAnalyst');
    return t('adminRoleViewer');
  };

  return (
    <div className="space-y-6">
      <div className="ps-page-header">
        <div>
          <h2 className="ps-page-title">{t('adminTitle')}</h2>
          <p className="ps-page-subtitle">
            {t('adminSubtitle')}
          </p>
        </div>

        <div className="flex items-center gap-2">
          <a
            href="/api/openapi.json"
            target="_blank"
            rel="noreferrer"
            className="ps-btn-secondary"
          >
            {t('adminOpenApi')}
          </a>
          <button
            type="button"
            onClick={() => void apiClient.downloadBlob('/api/backup/export', `packetscope-backup-${orgId}.json`)}
            className="ps-btn-primary"
          >
            {t('adminBackupExport')}
          </button>
        </div>
      </div>

      <div className="ps-panel p-5 space-y-4">
        <h3 className="ps-section-title">{t('adminMembersTitle')}</h3>
        {msg && <p className="text-xs text-blue-400">{msg}</p>}
        <form onSubmit={handleAssignMember} className="flex flex-wrap gap-3">
          <input
            type="email"
            dir="ltr"
            required
            aria-label={t('adminColEmail')}
            value={inviteEmail}
            onChange={(e) => setInviteEmail(e.target.value)}
            placeholder={t('adminEmailPlaceholder')}
            className="ps-input flex-1 min-w-[220px] px-3 py-2"
          />
          <select
            aria-label={t('adminColRole')}
            value={inviteRole}
            onChange={(e) => setInviteRole(e.target.value as any)}
            className="ps-select px-3 py-2"
          >
            <option value="admin">{t('adminRoleAdmin')}</option>
            <option value="analyst">{t('adminRoleAnalyst')}</option>
            <option value="viewer">{t('adminRoleViewer')}</option>
          </select>
          <button type="submit" className="ps-btn-primary">
            {t('adminAssignBtn')}
          </button>
        </form>

        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-3 font-medium text-start">{t('adminColOperator')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('adminColEmail')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('adminColRole')}</th>
              <th className="py-2.5 ps-3 font-medium text-start">{t('adminColJoined')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {members.map((m) => (
              <tr key={m.userId} className="ps-tr">
                <td className="py-2.5 pe-3 text-slate-200 font-medium">{m.displayName}</td>
                <td className="py-2.5 px-3 font-mono text-slate-400" dir="ltr">{m.email}</td>
                <td className="py-2.5 px-3 font-mono text-emerald-400">{roleLabel(m.role)}</td>
                <td className="py-2.5 ps-3 font-mono tabular-nums text-slate-400" dir="ltr">{formatTimestamp(m.joinedAt)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="ps-panel p-5 overflow-x-auto">
        <h3 className="ps-section-title mb-3">{t('adminAuditTitle')}</h3>
        <table className="w-full text-start text-xs border-collapse">
          <thead>
            <tr className="ps-table-head">
              <th className="py-2.5 pe-3 font-medium text-start">{t('colTimestamp')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('adminColActor')}</th>
              <th className="py-2.5 px-3 font-medium text-start">{t('adminColAction')}</th>
              <th className="py-2.5 ps-3 font-medium text-start">{t('adminColResource')}</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--ps-border-subtle)]">
            {auditLogs.length === 0 ? (
              <tr><td colSpan={4} className="py-6 text-center text-slate-500">{t('adminNoAudit')}</td></tr>
            ) : (
              auditLogs.map((log) => (
                <tr key={log.id} className="ps-tr">
                  <td className="py-2.5 pe-3 font-mono tabular-nums text-slate-400 whitespace-nowrap" dir="ltr">{formatTimestamp(log.createdAt)}</td>
                  <td className="py-2.5 px-3 text-slate-300" dir="ltr">{log.actorEmail || t('adminSystemActor')}</td>
                  <td className="py-2.5 px-3 font-mono text-blue-400" dir="ltr">{log.action}</td>
                  <td className="py-2.5 ps-3 font-mono text-slate-400" dir="ltr">{log.resourceType} · {log.resourceId || '—'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
