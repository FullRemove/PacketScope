import React, { useState } from 'react';
import { signInWithPopup } from 'firebase/auth';
import { ShieldCheck, Lock, ArrowRight } from 'lucide-react';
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
    <div className="min-h-screen bg-[var(--ps-bg-canvas)] text-slate-100 flex items-center justify-center p-4 sm:p-6 bg-[radial-gradient(ellipse_at_top,rgba(37,99,235,0.12),transparent_58%)]">
      <div className="ps-panel w-full max-w-4xl grid grid-cols-1 lg:grid-cols-12 overflow-hidden shadow-2xl">
        <div className="lg:col-span-5 p-7 sm:p-8 border-b lg:border-b-0 lg:border-e border-[var(--ps-border-subtle)] flex flex-col justify-between bg-[var(--ps-bg-rail)]">
          <div>
            <div className="flex items-center gap-2.5 mb-8">
              <div className="w-8 h-8 rounded-lg bg-blue-600/20 border border-blue-500/40 flex items-center justify-center text-blue-400">
                <ShieldCheck className="w-4 h-4" />
              </div>
              <span className="font-display text-lg font-semibold tracking-tight text-white">PacketScope</span>
            </div>

            <h1 className="font-display text-2xl font-semibold text-white tracking-tight leading-snug mb-3">
              {t('authHeroTitle')}
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed mb-6">
              {t('authHeroDesc')}
            </p>

            <div className="space-y-3.5 text-xs text-slate-300 border-t border-[var(--ps-border-subtle)] pt-5">
              <div>
                <p className="font-medium text-slate-200">{t('authZeroPayloadTitle')}</p>
                <p className="text-slate-400 mt-0.5 leading-relaxed">{t('authZeroPayloadDesc')}</p>
              </div>
              <div>
                <p className="font-medium text-slate-200">{t('authTenantTitle')}</p>
                <p className="text-slate-400 mt-0.5 leading-relaxed">{t('authTenantDesc')}</p>
              </div>
            </div>
          </div>

          <p className="text-[11px] text-slate-500 mt-8">{t('authFooterNote')}</p>
        </div>

        <div className="lg:col-span-7 p-7 sm:p-8">
          <div className="flex items-center justify-end mb-5">
            <LanguageSwitcher compact />
          </div>
          <div className="mb-6">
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
          </div>

          {error && (
            <div role="alert" className="mb-4 p-3 rounded-lg bg-red-950/50 border border-red-700/60 text-xs text-red-200">
              {error}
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
                    className="ps-input w-full px-3 py-2 text-sm"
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
                    className="ps-input w-full px-3 py-2 text-sm"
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
                className="ps-input w-full px-3 py-2 text-sm"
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
                className="ps-input w-full px-3 py-2 text-sm"
              />
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-400 cursor-pointer pt-1">
              <input
                type="checkbox"
                checked={authorizedConfirm}
                onChange={(e) => setAuthorizedConfirm(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 bg-[var(--ps-bg-canvas)] text-blue-600 focus-visible:ring-2 focus-visible:ring-blue-500"
              />
              <span className="leading-relaxed">{t('authConfirmCompliance')}</span>
            </label>

            <button
              type="submit"
              disabled={loading}
              className="ps-btn-primary w-full py-2.5 px-4 text-sm"
            >
              <Lock className="w-4 h-4" />
              <span>{loading ? t('authSubmitting') : mode === 'login' ? t('authSubmitLogin') : t('authSubmitRegister')}</span>
              <ArrowRight className="w-4 h-4 rtl:rotate-180" />
            </button>
          </form>

          <div className="relative my-5 flex items-center">
            <div className="flex-grow border-t border-[var(--ps-border-subtle)]" />
            <span className="px-3 text-xs text-slate-500">{t('authOr')}</span>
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
