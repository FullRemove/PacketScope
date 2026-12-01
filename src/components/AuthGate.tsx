import React, { useState } from 'react';
import { signInWithPopup } from 'firebase/auth';
import { AlertCircle, ArrowRight, Layers, Lock, ShieldCheck } from 'lucide-react';
import { auth, googleAuthProvider } from '../lib/firebase';
import { apiClient } from '../lib/api';
import { LanguageSwitcher, useI18n } from '../i18n/I18nContext';
import type { AuthUser, OrganizationSummary } from '../types/packetscope';

interface AuthGateProps {
  onAuthenticated: (token: string, user: AuthUser, orgs: OrganizationSummary[]) => void;
}

export function AuthGate({ onAuthenticated }: AuthGateProps) {
  const { t, isRtl } = useI18n();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [authorizedConfirm, setAuthorizedConfirm] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!authorizedConfirm) {
      setError(t('authComplianceError'));
      return;
    }

    setLoading(true);
    try {
      const endpoint = mode === 'login' ? '/api/auth/login' : '/api/auth/register';
      const body =
        mode === 'login'
          ? { email, password }
          : { email, password, displayName, organizationName };

      const res = await apiClient.request<{
        token: string;
        user: AuthUser;
        organizations: OrganizationSummary[];
      }>(endpoint, {
        method: 'POST',
        body: JSON.stringify(body),
      });

      onAuthenticated(res.token, res.user, res.organizations);
    } catch (err: any) {
      setError(err.message || 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleSignIn = async () => {
    setError(null);
    if (!authorizedConfirm) {
      setError(t('authComplianceError'));
      return;
    }
    setLoading(true);
    try {
      const cred = await signInWithPopup(auth, googleAuthProvider);
      const idToken = await cred.user.getIdToken();
      apiClient.setCredentials(idToken, null);
      const synced = await apiClient.request<{
        token?: string;
        user: AuthUser;
        organizations: OrganizationSummary[];
      }>('/api/auth/firebase-sync', {
        method: 'POST',
        body: JSON.stringify({ organizationName: organizationName.trim() || undefined }),
      });
      onAuthenticated(synced.token || idToken, synced.user, synced.organizations);
    } catch (err: any) {
      setError(err.message || 'Google sign-in failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen ps-auth-backdrop text-slate-100 flex items-center justify-center p-4 sm:p-6">
      <div className="ps-panel w-full max-w-[920px] grid grid-cols-1 lg:grid-cols-12 overflow-hidden shadow-[0_24px_64px_rgba(2,6,23,0.72)]">
        {/* Brand & Security Architecture Column */}
        <div className="lg:col-span-5 p-7 sm:p-8 border-b lg:border-b-0 lg:border-e border-[var(--ps-border-subtle)] flex flex-col justify-between bg-[var(--ps-bg-rail)]">
          <div>
            <div className="flex items-center gap-3 mb-7">
              <div className="w-9 h-9 rounded-lg bg-blue-500/15 border border-blue-400/35 flex items-center justify-center text-blue-400 shadow-[inset_0_1px_0_rgba(147,197,253,0.18)]">
                <ShieldCheck className="w-4.5 h-4.5" />
              </div>
              <div>
                <span className="font-display text-lg font-semibold tracking-tight text-white block leading-none">
                  PacketScope
                </span>
                <span className="font-mono text-[10px] text-slate-500 tracking-wide mt-1 block">
                  METADATA-ONLY TELEMETRY
                </span>
              </div>
            </div>

            <h1 className="font-display text-[1.5rem] sm:text-[1.625rem] font-semibold text-white tracking-[-0.022em] leading-[1.24] mb-3">
              {t('authHeroTitle')}
            </h1>
            <p className="text-[13px] text-slate-400 leading-relaxed mb-6">
              {t('authHeroDesc')}
            </p>

            <div className="divide-y divide-[var(--ps-border-subtle)] border-t border-[var(--ps-border-subtle)] text-xs">
              <div className="py-3.5 flex items-start gap-3">
                <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <p className="font-medium text-slate-200">{t('authZeroPayloadTitle')}</p>
                  <p className="text-slate-400 mt-0.5 leading-relaxed">{t('authZeroPayloadDesc')}</p>
                </div>
              </div>
              <div className="pt-3.5 flex items-start gap-3">
                <Layers className="w-3.5 h-3.5 text-blue-400 shrink-0 mt-0.5" />
                <div>
                  <p className="font-medium text-slate-200">{t('authTenantTitle')}</p>
                  <p className="text-slate-400 mt-0.5 leading-relaxed">{t('authTenantDesc')}</p>
                </div>
              </div>
            </div>
          </div>

          <p className="text-[11px] text-slate-500 mt-8 pt-4 border-t border-[var(--ps-border-subtle)] leading-relaxed">
            {t('authFooterNote')}
          </p>
        </div>

        {/* Auth Controls Column */}
        <div className="lg:col-span-7 p-7 sm:p-9 flex flex-col justify-center">
          <div className="flex flex-wrap items-center justify-between gap-3 mb-6">
            <div className="ps-segmented">
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setError(null);
                }}
                className={`ps-segmented-btn px-3.5 py-1.5 ${
                  mode === 'login' ? 'ps-segmented-btn-solid' : ''
                }`}
              >
                {t('authSignInTab')}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setError(null);
                }}
                className={`ps-segmented-btn px-3.5 py-1.5 ${
                  mode === 'register' ? 'ps-segmented-btn-solid' : ''
                }`}
              >
                {t('authRegisterTab')}
              </button>
            </div>
            <LanguageSwitcher compact />
          </div>

          {error && (
            <div
              role="alert"
              className="mb-5 p-3 rounded-lg bg-red-950/45 border border-red-500/40 text-xs text-red-200 flex items-start gap-2.5"
            >
              <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {mode === 'register' && (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label htmlFor="auth-display-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                    {t('authDisplayName')}
                  </label>
                  <input
                    id="auth-display-name"
                    type="text"
                    required
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Rivera"
                    className="ps-input w-full px-3.5 py-2.5 text-sm"
                  />
                </div>
                <div>
                  <label htmlFor="auth-org-name" className="block text-xs font-medium text-slate-300 mb-1.5">
                    {t('authOrgName')}
                  </label>
                  <input
                    id="auth-org-name"
                    type="text"
                    required
                    value={organizationName}
                    onChange={(e) => setOrganizationName(e.target.value)}
                    placeholder="Northstar NetOps"
                    className="ps-input w-full px-3.5 py-2.5 text-sm"
                  />
                </div>
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300 mb-1.5">
                {t('authEmail')}
              </label>
              <input
                id="auth-email"
                type="email"
                dir="ltr"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="operator@company.com"
                className="ps-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>

            <div>
              <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300 mb-1.5">
                {t('authPassword')}
              </label>
              <input
                id="auth-password"
                type="password"
                dir={password || !isRtl ? 'ltr' : 'rtl'}
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={t('authPasswordPlaceholder')}
                className="ps-input w-full px-3.5 py-2.5 text-sm"
              />
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-400 cursor-pointer pt-1 select-none">
              <input
                type="checkbox"
                checked={authorizedConfirm}
                onChange={(e) => setAuthorizedConfirm(e.target.checked)}
                className="mt-0.5 h-4 w-4 rounded border-slate-700 bg-[var(--ps-bg-canvas)] text-blue-600 focus-visible:ring-2 focus-visible:ring-blue-500 shrink-0"
              />
              <span className="leading-relaxed">{t('authConfirmCompliance')}</span>
            </label>

            <button
              type="submit"
              disabled={loading}
              className="ps-btn-primary w-full py-2.5 px-4 text-sm font-medium"
            >
              <Lock className="w-4 h-4" />
              <span>{loading ? t('authSubmitting') : mode === 'login' ? t('authSubmitLogin') : t('authSubmitRegister')}</span>
              <ArrowRight className="w-4 h-4 rtl:rotate-180" />
            </button>
          </form>

          <div className="relative my-5 flex items-center">
            <div className="flex-grow border-t border-[var(--ps-border-subtle)]" />
            <span className="px-3 text-[11px] font-medium text-slate-500">{t('authOr')}</span>
            <div className="flex-grow border-t border-[var(--ps-border-subtle)]" />
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={handleGoogleSignIn}
            className="ps-btn-secondary w-full py-2.5 px-4 text-sm"
          >
            {t('authGoogleSso')}
          </button>
        </div>
      </div>
    </div>
  );
}
