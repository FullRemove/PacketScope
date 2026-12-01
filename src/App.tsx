import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  BarChart3,
  Cpu,
  FileText,
  Globe,
  HardDrive,
  Layers,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Plus,
  Radio,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  X,
} from 'lucide-react';
import { signOut } from 'firebase/auth';
import { auth } from './lib/firebase';
import { apiClient, usePacketScopeSocket } from './lib/api';
import { AuthGate } from './components/AuthGate';
import { OverviewView } from './views/OverviewView';
import { LiveTrafficView } from './views/LiveTrafficView';
import { ApplicationIntelligenceView, ProtocolAnalysisView, StunTurnView } from './views/IntelligenceViews';
import { IpIntelligenceView, NetworkGeographyView } from './views/GeographyIpViews';
import { NetworkInventoryView, SensorsView } from './views/SensorsInventoryViews';
import { AdministrationView, AlertsView, AnalyticsView, ReportsView, SettingsView } from './views/OperationsViews';
import type { AuthUser, NavSection, OrganizationSummary, OverviewResponse, TrafficEventItem } from './types/packetscope';
import { LanguageSwitcher, useI18n } from './i18n/I18nContext';
import type { TranslationKey } from './i18n/translations';
import { mergeRealtimePacketsInto60mSeries } from './intelligence/trafficTimeline';
import { EndpointDrilldownDrawer } from './components/EndpointDrilldownDrawer';

const SESSION_STORAGE_KEY = 'packetscope_session_v1';

const NAV_GROUPS: Array<{
  groupKey: TranslationKey;
  items: Array<{ id: NavSection; labelKey: TranslationKey; icon: React.ComponentType<{ className?: string }> }>;
}> = [
  {
    groupKey: 'navGroupMonitoring',
    items: [
      { id: 'overview', labelKey: 'navOverview', icon: LayoutDashboard },
      { id: 'live-traffic', labelKey: 'navLiveTraffic', icon: Activity },
    ],
  },
  {
    groupKey: 'navGroupIntelligence',
    items: [
      { id: 'applications', labelKey: 'navApplications', icon: Layers },
      { id: 'protocols', labelKey: 'navProtocols', icon: Network },
      { id: 'stun-turn', labelKey: 'navStunTurn', icon: Radio },
    ],
  },
  {
    groupKey: 'navGroupTopology',
    items: [
      { id: 'geography', labelKey: 'navGeography', icon: Globe },
      { id: 'ip-intelligence', labelKey: 'navIpIntelligence', icon: Search },
      { id: 'sensors', labelKey: 'navSensors', icon: Cpu },
      { id: 'inventory', labelKey: 'navInventory', icon: HardDrive },
    ],
  },
  {
    groupKey: 'navGroupOperations',
    items: [
      { id: 'alerts', labelKey: 'navAlerts', icon: AlertTriangle },
      { id: 'analytics', labelKey: 'navAnalytics', icon: BarChart3 },
      { id: 'reports', labelKey: 'navReports', icon: FileText },
      { id: 'settings', labelKey: 'navSettings', icon: Settings },
      { id: 'administration', labelKey: 'navAdministration', icon: Shield },
    ],
  },
];

const NAV_ITEMS = NAV_GROUPS.flatMap((group) => group.items);

function getUserInitials(displayName?: string | null, email?: string | null): string {
  const src = (displayName || email || 'OP').trim();
  const parts = src.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return `${parts[0][0]}${parts[1][0]}`.toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}

export default function App() {
  const { t } = useI18n();
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [orgs, setOrgs] = useState<OrganizationSummary[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(null);
  const [activeNav, setActiveNav] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [overviewData, setOverviewData] = useState<OverviewResponse | null>(null);
  const [liveFeed, setLiveFeed] = useState<TrafficEventItem[]>([]);
  const [loadingOverview, setLoadingOverview] = useState(false);
  const [refreshSignal, setRefreshSignal] = useState(0);

  const [creatingOrg, setCreatingOrg] = useState(false);
  const [newOrgName, setNewOrgName] = useState('');
  const [restoringSession, setRestoringSession] = useState(true);
  const [inspectedIp, setInspectedIp] = useState<string | null>(null);

  const persistSession = useCallback((nextToken: string | null, nextOrgId: string | null) => {
    try {
      if (!nextToken) {
        window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
      } else {
        window.sessionStorage.setItem(
          SESSION_STORAGE_KEY,
          JSON.stringify({ token: nextToken, activeOrgId: nextOrgId })
        );
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  const handleAuthenticated = useCallback(
    (authToken: string, authUser: AuthUser, userOrgs: OrganizationSummary[]) => {
      const firstOrgId = userOrgs[0]?.id || null;
      apiClient.setCredentials(authToken, firstOrgId);
      persistSession(authToken, firstOrgId);
      setToken(authToken);
      setUser(authUser);
      setOrgs(userOrgs);
      setActiveOrgId(firstOrgId);
      setLiveFeed([]);
    },
    [persistSession]
  );

  useEffect(() => {
    let cancelled = false;
    const restore = async () => {
      try {
        const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
        if (!raw) return;
        const parsed = JSON.parse(raw) as { token?: string; activeOrgId?: string | null };
        if (!parsed?.token) return;
        apiClient.setCredentials(parsed.token, parsed.activeOrgId || null);
        const me = await apiClient.request<{ user: AuthUser; organizations: OrganizationSummary[] }>('/api/auth/me');
        if (cancelled) return;
        const restoredOrgs = me.organizations || [];
        const validOrgId =
          restoredOrgs.find((o) => o.id === parsed.activeOrgId)?.id || restoredOrgs[0]?.id || null;
        apiClient.setCredentials(parsed.token, validOrgId);
        persistSession(parsed.token, validOrgId);
        setToken(parsed.token);
        setUser(me.user);
        setOrgs(restoredOrgs);
        setActiveOrgId(validOrgId);
      } catch {
        apiClient.setCredentials(null, null);
        persistSession(null, null);
      } finally {
        if (!cancelled) setRestoringSession(false);
      }
    };
    void restore();
    return () => {
      cancelled = true;
    };
  }, [persistSession]);

  const fetchOverview = useCallback(async () => {
    if (!token || !activeOrgId) return;
    setLoadingOverview(true);
    try {
      const res = await apiClient.request<OverviewResponse>('/api/dashboard/overview');
      setOverviewData(res);
      setLiveFeed(res.recentFeed || []);
    } finally {
      setLoadingOverview(false);
    }
  }, [token, activeOrgId]);

  useEffect(() => {
    if (token && activeOrgId) {
      apiClient.setCredentials(token, activeOrgId);
      persistSession(token, activeOrgId);
      void fetchOverview();
    }
  }, [token, activeOrgId, fetchOverview, persistSession]);

  const wsConnected = usePacketScopeSocket(
    token,
    activeOrgId,
    useCallback(
      (evt) => {
        if (evt.type === 'traffic:ingested' && Array.isArray(evt.data?.recentPackets)) {
          setLiveFeed((prev) => {
            const seen = new Set<string>();
            const merged = [...evt.data.recentPackets, ...prev].filter((item) => {
              if (seen.has(item.id)) return false;
              seen.add(item.id);
              return true;
            });
            return merged.slice(0, 25);
          });
          setOverviewData((prev) => {
            if (!prev) return prev;
            return {
              ...prev,
              volumeLast60m: mergeRealtimePacketsInto60mSeries(
                prev.volumeLast60m || [],
                evt.data.recentPackets
              ),
            };
          });
          setRefreshSignal((s) => s + 1);
          void fetchOverview();
        } else if (evt.type === 'sensor:heartbeat' || evt.type === 'alerts:updated') {
          setRefreshSignal((s) => s + 1);
          void fetchOverview();
        }
      },
      [fetchOverview]
    )
  );

  const handleSignOut = async () => {
    try {
      await signOut(auth);
    } catch {
      // ignore if signed in via local operator credentials
    }
    apiClient.setCredentials(null, null);
    persistSession(null, null);
    setToken(null);
    setUser(null);
    setOrgs([]);
    setActiveOrgId(null);
    setOverviewData(null);
    setLiveFeed([]);
    setInspectedIp(null);
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newOrgName.trim()) return;
    const created = await apiClient.request<OrganizationSummary>('/api/organizations', {
      method: 'POST',
      body: JSON.stringify({ name: newOrgName.trim() }),
    });
    setOrgs((prev) => [...prev, created]);
    setActiveOrgId(created.id);
    setNewOrgName('');
    setCreatingOrg(false);
  };

  if (restoringSession) {
    return (
      <div className="min-h-screen bg-[var(--ps-bg-canvas)] text-slate-300 flex items-center justify-center text-xs font-mono">
        {t('commonLoading')}
      </div>
    );
  }

  if (!token || !user || !activeOrgId) {
    return <AuthGate onAuthenticated={handleAuthenticated} />;
  }

  const activeOrg = orgs.find((o) => o.id === activeOrgId);
  const currentNavItem = NAV_ITEMS.find((n) => n.id === activeNav);
  const currentTitle = currentNavItem ? t(currentNavItem.labelKey) : t('navOverview');
  const initials = getUserInitials(user.displayName, user.email);

  return (
    <div className="min-h-screen bg-[var(--ps-bg-canvas)] text-slate-100 flex">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-[260px] lg:flex-col lg:fixed lg:inset-y-0 lg:start-0 bg-[var(--ps-bg-rail)] border-e border-[var(--ps-border-subtle)]">
        <div className="h-14 px-5 flex items-center gap-2.5 border-b border-[var(--ps-border-subtle)] shrink-0">
          <div className="w-7 h-7 rounded-lg bg-blue-500/15 border border-blue-400/35 flex items-center justify-center text-blue-400 shadow-[inset_0_1px_0_rgba(147,197,253,0.16)]">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <span className="font-display text-[15px] font-semibold tracking-tight text-white whitespace-nowrap">
            PacketScope
          </span>
        </div>

        <div className="p-3.5 border-b border-[var(--ps-border-subtle)] shrink-0">
          <div className="flex items-center justify-between mb-1.5">
            <label htmlFor="org-switcher" className="text-[11px] font-medium text-slate-400">
              {t('orgWorkspace')}
            </label>
            {!creatingOrg && (
              <button
                type="button"
                onClick={() => setCreatingOrg(true)}
                className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-400 hover:text-blue-300 rounded focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
              >
                <Plus className="w-3 h-3" />
                <span>{t('commonAdd')}</span>
              </button>
            )}
          </div>
          <select
            id="org-switcher"
            value={activeOrgId}
            onChange={(e) => setActiveOrgId(e.target.value)}
            className="ps-select w-full px-2.5 py-1.5"
          >
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name} ({o.role})
              </option>
            ))}
          </select>
          {creatingOrg && (
            <form onSubmit={handleCreateOrg} className="mt-2 flex gap-1.5">
              <input
                type="text"
                required
                value={newOrgName}
                onChange={(e) => setNewOrgName(e.target.value)}
                placeholder={t('newOrgPlaceholder')}
                className="ps-input flex-1 min-w-0 px-2.5 py-1"
              />
              <button type="submit" className="ps-btn-primary px-2.5 py-1 min-h-0">
                {t('commonAdd')}
              </button>
              <button
                type="button"
                onClick={() => {
                  setCreatingOrg(false);
                  setNewOrgName('');
                }}
                aria-label={t('commonCancel')}
                className="ps-btn-icon"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </form>
          )}
        </div>

        <nav className="flex-1 px-2.5 py-3.5 space-y-4 overflow-y-auto" aria-label="Primary Navigation">
          {NAV_GROUPS.map((group) => (
            <div key={group.groupKey} className="space-y-0.5">
              <p className="px-3 pb-1 text-[11px] font-medium text-slate-500">
                {t(group.groupKey)}
              </p>
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setActiveNav(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={`relative w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg transition-colors whitespace-nowrap text-start focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 cursor-pointer ${
                      active
                        ? 'bg-blue-500/[0.12] text-blue-100'
                        : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/45'
                    }`}
                  >
                    {active && (
                      <span
                        className="absolute start-0 top-1.5 bottom-1.5 w-[3px] rounded-e bg-blue-400"
                        aria-hidden="true"
                      />
                    )}
                    <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`} />
                    <span className="truncate">{t(item.labelKey)}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="p-3.5 border-t border-[var(--ps-border-subtle)] flex items-center justify-between gap-2.5 text-xs bg-[#070b14] shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            <div
              className="w-8 h-8 rounded-lg bg-slate-800/80 border border-white/10 flex items-center justify-center font-display text-[11px] font-semibold text-slate-200 shrink-0"
              aria-hidden="true"
            >
              {initials}
            </div>
            <div className="min-w-0">
              <p className="font-medium text-slate-200 truncate">{user.displayName}</p>
              <p className="text-[11px] text-slate-500 truncate" dir="ltr">{user.email}</p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleSignOut()}
            aria-label={t('signOut')}
            title={t('signOut')}
            className="ps-btn-icon shrink-0"
          >
            <LogOut className="w-4 h-4 rtl:rotate-180" />
          </button>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/75 backdrop-blur-xs" onClick={() => setMobileMenuOpen(false)} />
          <aside className="relative w-72 max-w-[85vw] bg-[var(--ps-bg-rail)] border-e border-[var(--ps-border-strong)] flex flex-col h-full shadow-2xl">
            <div className="h-14 px-4 flex items-center justify-between border-b border-[var(--ps-border-subtle)]">
              <div className="flex items-center gap-2">
                <div className="w-7 h-7 rounded-lg bg-blue-500/15 border border-blue-400/35 flex items-center justify-center text-blue-400">
                  <ShieldCheck className="w-3.5 h-3.5" />
                </div>
                <span className="font-display font-semibold text-white">PacketScope</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label={t('navCloseMenu')}
                className="ps-btn-icon"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-3.5 border-b border-[var(--ps-border-subtle)] space-y-2.5">
              <div>
                <label htmlFor="mobile-org-switcher" className="block text-[11px] font-medium text-slate-400 mb-1">
                  {t('orgWorkspace')}
                </label>
                <select
                  id="mobile-org-switcher"
                  value={activeOrgId}
                  onChange={(e) => setActiveOrgId(e.target.value)}
                  className="ps-select w-full px-2.5 py-1.5"
                >
                  {orgs.map((o) => (
                    <option key={o.id} value={o.id}>
                      {o.name} ({o.role})
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-slate-400">{t('languageLabel')}</span>
                <LanguageSwitcher compact />
              </div>
            </div>
            <nav className="flex-1 p-3 pb-5 space-y-4 overflow-y-auto" aria-label="Mobile Navigation">
              {NAV_GROUPS.map((group) => (
                <div key={`m-${group.groupKey}`} className="space-y-0.5">
                  <p className="px-3 pb-1 text-[11px] font-medium text-slate-500">
                    {t(group.groupKey)}
                  </p>
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = activeNav === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          setActiveNav(item.id);
                          setMobileMenuOpen(false);
                        }}
                        aria-current={active ? 'page' : undefined}
                        className={`relative w-full flex items-center gap-2.5 px-3 min-h-[40px] py-2 text-xs font-medium rounded-lg text-start focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400 ${
                          active
                            ? 'bg-blue-500/[0.12] text-blue-100'
                            : 'text-slate-300 hover:bg-slate-800/50'
                        }`}
                      >
                        {active && (
                          <span
                            className="absolute start-0 top-1.5 bottom-1.5 w-[3px] rounded-e bg-blue-400"
                            aria-hidden="true"
                          />
                        )}
                        <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-500'}`} />
                        <span>{t(item.labelKey)}</span>
                      </button>
                    );
                  })}
                </div>
              ))}
            </nav>
            <div className="p-3.5 border-t border-[var(--ps-border-subtle)] flex items-center justify-between text-xs gap-2 bg-[#070b14]">
              <span className="text-slate-300 truncate" dir="ltr">{user.email}</span>
              <button type="button" onClick={() => void handleSignOut()} className="text-red-400 hover:text-red-300 font-medium shrink-0 px-2 py-1">
                {t('signOut')}
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 lg:ps-[260px] flex flex-col min-w-0">
        <header className="h-14 px-4 sm:px-6 border-b border-[var(--ps-border-subtle)] bg-[#090e19]/85 backdrop-blur-md flex items-center justify-between gap-3 sticky top-0 z-30">
          <div className="flex items-center gap-2.5 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label={t('navOpenMenu')}
              className="lg:hidden ps-btn-icon shrink-0 min-w-[38px] min-h-[38px]"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400 min-w-0">
              <span className="hidden sm:inline text-slate-300 font-medium truncate">{activeOrg?.name}</span>
              <span className="hidden sm:inline text-slate-600" aria-hidden="true">/</span>
              <span className="text-white font-semibold tracking-tight truncate">{currentTitle}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 sm:gap-3 text-xs shrink-0">
            <LanguageSwitcher compact />
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px] text-slate-300 px-2.5 py-1.5 rounded-lg bg-[var(--ps-bg-canvas)] border border-[var(--ps-border-subtle)]">
              <span
                className={`w-1.5 h-1.5 rounded-xs ${wsConnected ? 'bg-emerald-400' : 'bg-amber-400'}`}
                aria-hidden="true"
              />
              <span className="hidden sm:inline">{wsConnected ? t('streamConnected') : t('streamReconnecting')}</span>
              <span className="sm:hidden">{wsConnected ? t('streamLiveShort') : t('streamSyncShort')}</span>
            </span>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {activeNav === 'overview' && (
            <OverviewView
              data={overviewData}
              liveFeed={liveFeed}
              loading={loadingOverview}
              onRefresh={() => void fetchOverview()}
              onNavigate={setActiveNav}
              onInspectIp={setInspectedIp}
            />
          )}
          {activeNav === 'live-traffic' && <LiveTrafficView refreshSignal={refreshSignal} onInspectIp={setInspectedIp} />}
          {activeNav === 'applications' && <ApplicationIntelligenceView refreshSignal={refreshSignal} />}
          {activeNav === 'protocols' && <ProtocolAnalysisView refreshSignal={refreshSignal} onInspectIp={setInspectedIp} />}
          {activeNav === 'stun-turn' && <StunTurnView refreshSignal={refreshSignal} />}
          {activeNav === 'geography' && <NetworkGeographyView refreshSignal={refreshSignal} onInspectIp={setInspectedIp} />}
          {activeNav === 'ip-intelligence' && <IpIntelligenceView refreshSignal={refreshSignal} onInspectIp={setInspectedIp} />}
          {activeNav === 'sensors' && <SensorsView refreshSignal={refreshSignal} />}
          {activeNav === 'inventory' && <NetworkInventoryView refreshSignal={refreshSignal} onInspectIp={setInspectedIp} />}
          {activeNav === 'alerts' && <AlertsView refreshSignal={refreshSignal} />}
          {activeNav === 'analytics' && <AnalyticsView refreshSignal={refreshSignal} />}
          {activeNav === 'reports' && <ReportsView refreshSignal={refreshSignal} />}
          {activeNav === 'settings' && <SettingsView />}
          {activeNav === 'administration' && <AdministrationView orgId={activeOrgId} />}
        </main>
      </div>

      <EndpointDrilldownDrawer
        ip={inspectedIp}
        onClose={() => setInspectedIp(null)}
        onInspectIp={setInspectedIp}
      />
    </div>
  );
}
