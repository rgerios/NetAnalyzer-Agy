import { lazy, Suspense, useCallback, useEffect, useRef, useState } from 'react';
import { ParticleBackground } from './components/ParticleBackground.tsx';
import { CommandPalette } from './components/CommandPalette.tsx';
import { ErrorBoundary } from './components/ErrorBoundary.tsx';
import { LoginView } from './components/LoginView.tsx';
import { NotificationToastStack } from './components/NotificationToastStack.tsx';
import { Sidebar } from './components/Sidebar.tsx';
import { TopBar } from './components/TopBar.tsx';
import type { ActiveSection, AuditOverview, AuthStatus, FirewallVendor } from './types.ts';
import { VENDOR_THEMES } from './utils/vendorTheme.ts';
import { setSelectedSiteId, vendorApiUrl } from './utils/vendorApi.ts';

const AccountPasswordModal = lazy(() =>
  import('./components/AccountPasswordModal.tsx').then((m) => ({ default: m.AccountPasswordModal }))
);
const UsersManagerModal = lazy(() =>
  import('./components/UsersManagerModal.tsx').then((m) => ({ default: m.UsersManagerModal }))
);
const TodayView = lazy(() =>
  import('./components/TodayView.tsx').then((m) => ({ default: m.TodayView }))
);
const ExecutiveView = lazy(() =>
  import('./components/ExecutiveView.tsx').then((m) => ({ default: m.ExecutiveView }))
);
const AiAnalystView = lazy(() =>
  import('./components/AiAnalystView.tsx').then((m) => ({ default: m.AiAnalystView }))
);
const ConnectLinuxView = lazy(() =>
  import('./components/ConnectLinuxView.tsx').then((m) => ({ default: m.ConnectLinuxView }))
);
const BehaviorView = lazy(() =>
  import('./components/BehaviorView.tsx').then((m) => ({ default: m.BehaviorView }))
);
const TroubleshootingView = lazy(() =>
  import('./components/TroubleshootingView.tsx').then((m) => ({ default: m.TroubleshootingView }))
);
const DestinationsView = lazy(() =>
  import('./components/DestinationsView.tsx').then((m) => ({ default: m.DestinationsView }))
);
const AwsConnectView = lazy(() =>
  import('./components/AwsConnectView.tsx').then((m) => ({ default: m.AwsConnectView }))
);
const AwsLogView = lazy(() =>
  import('./components/AwsLogView.tsx').then((m) => ({ default: m.AwsLogView }))
);
const AwsOverviewView = lazy(() =>
  import('./components/AwsOverviewView.tsx').then((m) => ({ default: m.AwsOverviewView }))
);
const OverviewView = lazy(() =>
  import('./components/OverviewView.tsx').then((m) => ({ default: m.OverviewView }))
);
const PcapView = lazy(() =>
  import('./components/PcapView.tsx').then((m) => ({ default: m.PcapView }))
);
const ReportsView = lazy(() =>
  import('./components/ReportsView.tsx').then((m) => ({ default: m.ReportsView }))
);
const SyslogView = lazy(() =>
  import('./components/SyslogView.tsx').then((m) => ({ default: m.SyslogView }))
);
const UnusedNatsView = lazy(() =>
  import('./components/UnusedNatsView.tsx').then((m) => ({ default: m.UnusedNatsView }))
);
const ResourcesView = lazy(() =>
  import('./components/ResourcesView.tsx').then((m) => ({ default: m.ResourcesView }))
);
const ConfigHistoryView = lazy(() =>
  import('./components/ConfigHistoryView.tsx').then((m) => ({ default: m.ConfigHistoryView }))
);
const UnusedRulesView = lazy(() =>
  import('./components/UnusedRulesView.tsx').then((m) => ({ default: m.UnusedRulesView }))
);

function ViewFallback() {
  return (
    <div className="space-y-4 animate-pulse">
      <div className="h-8 w-56 bg-slate-200/70 rounded" />
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="h-28 bg-white border border-[var(--fw-border)] rounded-xl" />
        <div className="h-28 bg-white border border-[var(--fw-border)] rounded-xl" />
        <div className="h-28 bg-white border border-[var(--fw-border)] rounded-xl" />
        <div className="h-28 bg-white border border-[var(--fw-border)] rounded-xl" />
      </div>
      <div className="h-72 bg-white border border-[var(--fw-border)] rounded-xl" />
    </div>
  );
}

const ALL_VENDORS: FirewallVendor[] = ['sonicwall', 'fortigate', 'aws'];
const VENDOR_STORAGE_KEY = 'fwaudit:active-vendor';
const COLOR_MODE_STORAGE_KEY = 'fwaudit:color-mode';
const TOAST_POPUPS_STORAGE_KEY = 'fwaudit:toast-popups';

function readInitialVendor(): FirewallVendor {
  try {
    const saved = localStorage.getItem(VENDOR_STORAGE_KEY);
    return saved === 'fortigate' || saved === 'aws' ? saved : 'sonicwall';
  } catch {
    return 'sonicwall';
  }
}

function readInitialColorMode(): 'light' | 'dark' {
  try {
    return localStorage.getItem(COLOR_MODE_STORAGE_KEY) === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}

function readInitialToastPopups(): boolean {
  try {
    // Desligado por padrão: os popups cobriam o conteúdo; quem já ativou mantém a escolha
    return localStorage.getItem(TOAST_POPUPS_STORAGE_KEY) === 'true';
  } catch {
    return false;
  }
}

function AppShell() {
  const [activeVendor, setActiveVendor] = useState<FirewallVendor>(readInitialVendor);
  const [colorMode, setColorMode] = useState<'light' | 'dark'>(readInitialColorMode);
  const [toastPopupsEnabled, setToastPopupsEnabled] = useState<boolean>(readInitialToastPopups);
  const [auth, setAuth] = useState<AuthStatus | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [showPasswordModal, setShowPasswordModal] = useState(false);
  const [showUsersModal, setShowUsersModal] = useState(false);

  const [activeSection, setActiveSection] = useState<ActiveSection>('overview');
  const [overview, setOverview] = useState<AuditOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingSample, setLoadingSample] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const [pendingAiPrompt, setPendingAiPrompt] = useState<string | null>(null);
  const [pendingSyslogQuery, setPendingSyslogQuery] = useState<string | null>(null);
  const [pendingWhois, setPendingWhois] = useState<string | null>(null);
  const consumePendingWhois = useCallback(() => setPendingWhois(null), []);
  const handleWhois = (ip: string) => {
    setPendingWhois(ip);
    setActiveSection('troubleshooting');
  };
  const [openAlertConfigSignal, setOpenAlertConfigSignal] = useState(0);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((open) => !open);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-vendor', activeVendor);
    try {
      localStorage.setItem(VENDOR_STORAGE_KEY, activeVendor);
    } catch {
      // ignore storage quota errors
    }
  }, [activeVendor]);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', colorMode);
    try {
      localStorage.setItem(COLOR_MODE_STORAGE_KEY, colorMode);
    } catch {
      // ignore storage quota errors
    }
  }, [colorMode]);

  useEffect(() => {
    try {
      localStorage.setItem(TOAST_POPUPS_STORAGE_KEY, String(toastPopupsEnabled));
    } catch {
      // ignore storage quota errors
    }
  }, [toastPopupsEnabled]);

  const [booting, setBooting] = useState(false);

  const fetchAuthStatus = useCallback(async () => {
    let retryLater = false;
    try {
      const res = await fetch('/api/auth/status');
      if (res.ok) {
        const data = (await res.json()) as AuthStatus;
        setAuth(data);
        setBooting(false);
      } else if (res.status === 503 || res.status === 502 || res.status === 504) {
        // Backend ainda carregando o banco (ou reiniciando): tenta de novo em vez de mostrar o login
        retryLater = true;
        setBooting(true);
      }
    } catch {
      retryLater = true;
      setBooting(true);
    } finally {
      if (!retryLater) setAuthChecking(false);
    }
    if (retryLater) setTimeout(() => void fetchAuthStatus(), 3000);
  }, []);

  useEffect(() => {
    void fetchAuthStatus();
  }, [fetchAuthStatus]);

  // Usuário somente-leitura: se o ambiente salvo no navegador não foi liberado para ele, cai no primeiro que foi
  useEffect(() => {
    if (auth?.role === 'viewer' && auth.vendors.length > 0 && !auth.vendors.includes(activeVendor)) {
      setActiveVendor(auth.vendors[0]);
    }
  }, [auth?.role, auth?.vendors, activeVendor]);

  const overviewAbortRef = useRef<AbortController | null>(null);

  const fetchOverview = useCallback(async () => {
    if (!auth?.authenticated) return;
    overviewAbortRef.current?.abort();
    const controller = new AbortController();
    overviewAbortRef.current = controller;
    try {
      const res = await fetch(vendorApiUrl(activeVendor, '/overview'), {
        signal: controller.signal,
      });
      if (res.status === 401) {
        setAuth((prev) => (prev ? { ...prev, authenticated: false, username: null } : prev));
        return;
      }
      if (res.ok) {
        const data = (await res.json()) as AuditOverview;
        if (data.activeSite?.id) setSelectedSiteId(activeVendor, data.activeSite.id);
        setOverview(data);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') return;
    } finally {
      if (overviewAbortRef.current === controller) {
        setLoading(false);
      }
    }
  }, [auth?.authenticated, activeVendor]);

  useEffect(() => {
    return () => {
      overviewAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (auth?.authenticated) {
      void fetchOverview();
    }
  }, [auth?.authenticated, fetchOverview, refreshToken]);

  useEffect(() => {
    if (!auth?.authenticated) return;
    // Com o receptor UDP ativo a tela acompanha quase em tempo real; sem ele, ainda assim
    // atualiza periodicamente para refletir alertas e a sincronização automática.
    const interval = setInterval(
      () => {
        if (document.visibilityState === 'visible') void fetchOverview();
      },
      overview?.udpStatus.running ? 5000 : 20000
    );
    return () => clearInterval(interval);
  }, [auth?.authenticated, overview?.udpStatus.running, fetchOverview]);

  // Toda resposta com overview define também o firewall desta aba (criação, exclusão, troca)
  const applyOverview = useCallback(
    (next: AuditOverview) => {
      if (next.activeSite?.id) setSelectedSiteId(activeVendor, next.activeSite.id);
      setOverview(next);
    },
    [activeVendor]
  );

  const handleDataChanged = useCallback(() => {
    setRefreshToken((n) => n + 1);
  }, []);

  const handleSelectVendor = (nextVendor: FirewallVendor) => {
    if (nextVendor === activeVendor) return;
    setOverview(null);
    setLoading(true);
    setPendingAiPrompt(null);
    setPendingSyslogQuery(null);
    // Seções exclusivas do AWS não existem nos firewalls
    if (nextVendor !== 'aws' && (activeSection === 'alb' || activeSection === 'vpcflow' || activeSection === 'waf')) {
      setActiveSection('overview');
    }
    // O ambiente AWS usa telas próprias por recurso (ALB/VPC/WAF) e não tem regras/NATs de borda
    if (nextVendor === 'aws' && (activeSection === 'rules' || activeSection === 'nats' || activeSection === 'syslogs' || activeSection === 'resources')) {
      setActiveSection('overview');
    }
    if (nextVendor !== 'sonicwall' && activeSection === 'config-history') setActiveSection('overview');
    setActiveVendor(nextVendor);
    setRefreshToken((n) => n + 1);
  };

  const handleAuthenticated = (_username: string) => {
    setLoading(true);
    setRefreshToken((n) => n + 1);
    void fetchAuthStatus();
  };

  const handleLogout = async () => {
    await fetch('/api/auth/logout', { method: 'POST' });
    setOverview(null);
    setAuth((prev) => (prev ? { ...prev, authenticated: false, username: null } : prev));
  };

  const handleSelectSite = async (siteId: string) => {
    setSelectedSiteId(activeVendor, siteId);
    const res = await fetch(vendorApiUrl(activeVendor, `/sites/${siteId}/select`), {
      method: 'POST',
    });
    if (res.ok) {
      const data = await res.json();
      if (data.overview) applyOverview(data.overview);
      setRefreshToken((n) => n + 1);
    }
  };

  const handleLoadSample = async () => {
    setLoadingSample(true);
    try {
      const res = await fetch(vendorApiUrl(activeVendor, '/sample/load'), { method: 'POST' });
      if (res.ok) {
        const data = await res.json();
        if (data.overview) applyOverview(data.overview);
        setRefreshToken((n) => n + 1);
      }
    } finally {
      setLoadingSample(false);
    }
  };

  const handleAnalyzeEventWithAi = (prompt: string) => {
    setPendingAiPrompt(prompt);
    setActiveSection('ai');
  };

  const handleInvestigateSyslog = (query: string) => {
    setPendingSyslogQuery(query);
    setActiveSection('syslogs');
  };

  const handleOpenAlertConfig = () => {
    setActiveSection('overview');
    setOpenAlertConfigSignal((n) => n + 1);
  };

  if (authChecking) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-white border border-[var(--fw-border)] rounded-lg p-8 text-center">
          <div className="h-2 w-40 mx-auto rounded bg-[var(--fw-surface-alt)] animate-pulse" />
          <p className="mt-4 text-xs text-[var(--fw-text-muted)]" role="status">
            {booting
              ? 'Iniciando o servidor e carregando os dados do banco. Isso pode levar alguns minutos na primeira subida…'
              : 'Carregando…'}
          </p>
        </div>
      </div>
    );
  }

  if (!auth?.authenticated) {
    return (
      <LoginView
        needsSetup={auth?.needsSetup ?? false}
        onAuthenticated={handleAuthenticated}
      />
    );
  }

  return (
    <div className="min-h-screen text-[var(--fw-text)] flex transition-colors">
      <Sidebar
        vendor={activeVendor}
        onSelectVendor={handleSelectVendor}
        activeSection={activeSection}
        onSelectSection={(section) => {
          setActiveSection(section);
          setMenuOpen(false);
        }}
        mobileOpen={menuOpen}
        overview={overview}
        authUsername={auth.username}
        role={auth.role}
        allowedVendors={auth.vendors}
        onSelectSite={(siteId) => void handleSelectSite(siteId)}
        onOpenPasswordModal={() => setShowPasswordModal(true)}
        onOpenUsersModal={() => setShowUsersModal(true)}
        onLogout={() => void handleLogout()}
      />

      {menuOpen && (
        <button
          type="button"
          aria-label="Fechar menu"
          onClick={() => setMenuOpen(false)}
          className="fixed inset-0 z-40 bg-black/40 lg:hidden"
        />
      )}

      <div className="flex-1 flex flex-col min-w-0">
        <TopBar
          vendor={activeVendor}
          activeSection={activeSection}
          activeSiteName={overview?.activeSite?.name}
          overview={overview}
          readOnly={auth.role === 'viewer'}
          onGoToConnect={() => setActiveSection('connect')}
          onOpenAlertConfig={handleOpenAlertConfig}
          onInvestigateSyslog={handleInvestigateSyslog}
          onOpenPalette={() => setPaletteOpen(true)}
          onToggleMenu={() => setMenuOpen((open) => !open)}
          menuOpen={menuOpen}
          toastPopupsEnabled={toastPopupsEnabled}
          onToggleToastPopups={() => setToastPopupsEnabled((v) => !v)}
          colorMode={colorMode}
          onToggleColorMode={() => setColorMode((m) => (m === 'dark' ? 'light' : 'dark'))}
        />

        <main className="flex-1 p-3 sm:p-6 max-w-[1440px] w-full mx-auto min-w-0">
          <ErrorBoundary resetKey={`${activeVendor}:${activeSection}`}>
            <Suspense fallback={<ViewFallback />}>
              {activeSection === 'overview' && activeVendor === 'aws' && (
                <AwsOverviewView
                  vendor={activeVendor}
                  overview={overview}
                  loading={loading}
                  refreshToken={refreshToken}
                  onNavigate={setActiveSection}
                  onLoadSample={() => void handleLoadSample()}
                />
              )}

              {activeSection === 'overview' && activeVendor !== 'aws' && (
                <OverviewView
                  vendor={activeVendor}
                  overview={overview}
                  loading={loading}
                  onNavigate={setActiveSection}
                  onLoadSample={() => void handleLoadSample()}
                  onOverviewUpdated={applyOverview}
                  onInvestigateSyslog={handleInvestigateSyslog}
                  onAnalyzeWithAi={handleAnalyzeEventWithAi}
                  openAlertConfigSignal={openAlertConfigSignal}
                />
              )}

              {activeSection === 'executive' && (
                <ExecutiveView
                  vendors={auth.role === 'viewer' ? auth.vendors : ALL_VENDORS}
                  refreshToken={refreshToken}
                  canConfigure={auth.role !== 'viewer'}
                  onOpen={(v, section) => {
                    handleSelectVendor(v);
                    setActiveSection(section);
                  }}
                />
              )}

              {activeSection === 'today' && (
                <TodayView
                  vendor={activeVendor}
                  overview={overview}
                  username={auth.username}
                  refreshToken={refreshToken}
                  onInvestigate={handleInvestigateSyslog}
                  onAskAi={handleAnalyzeEventWithAi}
                  onNavigate={setActiveSection}
                />
              )}

              {activeSection === 'syslogs' && (
                <SyslogView
                  vendor={activeVendor}
                  refreshToken={refreshToken}
                  onDataChanged={handleDataChanged}
                  onAnalyzeEvent={handleAnalyzeEventWithAi}
                  pendingQuery={pendingSyslogQuery}
                  onConsumePendingQuery={() => setPendingSyslogQuery(null)}
                  readOnly={auth.role === 'viewer'}
                />
              )}

              {activeVendor === 'aws' && (activeSection === 'alb' || activeSection === 'vpcflow' || activeSection === 'waf') && (
                <AwsLogView
                  key={activeSection}
                  vendor={activeVendor}
                  resource={activeSection}
                  refreshToken={refreshToken}
                  onDataChanged={handleDataChanged}
                  onAnalyzeEvent={handleAnalyzeEventWithAi}
                />
              )}

              {activeSection === 'pcap' && <PcapView key={activeVendor} vendor={activeVendor} />}

              {activeSection === 'behavior' && (
                <BehaviorView
                  vendor={activeVendor}
                  overview={overview}
                  vendors={auth.role === 'viewer' ? auth.vendors : ALL_VENDORS}
                  onSelectVendor={handleSelectVendor}
                  refreshToken={refreshToken}
                  onInvestigate={handleInvestigateSyslog}
                  onWhois={handleWhois}
                  onAskAi={handleAnalyzeEventWithAi}
                />
              )}

              {activeSection === 'troubleshooting' && (
                <TroubleshootingView
                  key={activeVendor}
                  vendor={activeVendor}
                  initialWhois={pendingWhois ?? undefined}
                  onConsumeInitialWhois={consumePendingWhois}
                  onInvestigate={handleInvestigateSyslog}
                />
              )}

              {activeSection === 'destinations' && (
                <DestinationsView
                  vendor={activeVendor}
                  refreshToken={refreshToken}
                  onInvestigate={handleInvestigateSyslog}
                  onGoToConnect={() => setActiveSection('connect')}
                />
              )}

              {activeSection === 'rules' && (
                <UnusedRulesView
                  vendor={activeVendor}
                  refreshToken={refreshToken}
                  onGoToConnect={() => setActiveSection('connect')}
                />
              )}

              {activeSection === 'resources' && activeVendor !== 'aws' && overview && (
                <ResourcesView
                  key={`${activeVendor}:${overview.activeSite.id}`}
                  vendor={activeVendor}
                  overview={overview}
                  readOnly={auth.role === 'viewer'}
                  onGoToConnect={() => setActiveSection('connect')}
                />
              )}

              {activeSection === 'config-history' && activeVendor !== 'aws' && (
                <ConfigHistoryView
                  key={`${activeVendor}:${overview?.activeSite?.id ?? 'none'}`}
                  vendor={activeVendor}
                  readOnly={auth.role === 'viewer'}
                />
              )}

              {activeSection === 'nats' && (
                <UnusedNatsView
                  vendor={activeVendor}
                  refreshToken={refreshToken}
                  onGoToConnect={() => setActiveSection('connect')}
                />
              )}

              {activeSection === 'reports' && (
                <ReportsView
                  vendor={activeVendor}
                  refreshToken={refreshToken}
                  onGoToConnect={() => setActiveSection('connect')}
                  onLoadSample={() => void handleLoadSample()}
                />
              )}

              {activeSection === 'ai' && (
                <AiAnalystView
                  vendor={activeVendor}
                  overview={overview}
                  pendingPrompt={pendingAiPrompt}
                  onConsumePendingPrompt={() => setPendingAiPrompt(null)}
                />
              )}

              {activeSection === 'connect' && activeVendor === 'aws' && (
                <AwsConnectView vendor={activeVendor} onDataChanged={handleDataChanged} />
              )}

              {activeSection === 'connect' && activeVendor !== 'aws' && (
                <ConnectLinuxView
                  vendor={activeVendor}
                  overview={overview}
                  onDataChanged={handleDataChanged}
                  onOverviewUpdated={applyOverview}
                />
              )}

              {activeSection === 'connect' && auth.role !== 'viewer' && (
                <p className="mt-6 text-right text-xs text-[var(--fw-text-muted)]">
                  Sem equipamento para testar?{' '}
                  <button type="button" onClick={() => void handleLoadSample()} disabled={loadingSample} className="font-medium text-[var(--fw-accent)] hover:underline disabled:opacity-50">
                    {loadingSample ? 'Carregando…' : VENDOR_THEMES[activeVendor].sampleButtonLabel}
                  </button>
                </p>
              )}
            </Suspense>
          </ErrorBoundary>
        </main>

        <footer className="px-6 pb-4 pt-0 flex justify-end">
          <span
            title={`NetAnalyzer v.${__APP_VERSION__}`}
            className="text-[11px] font-mono text-[var(--fw-text-subtle)] bg-white/80 border border-[var(--fw-border)] rounded px-2 py-0.5 select-all"
          >
            v.{__APP_VERSION__}
          </span>
        </footer>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        vendor={activeVendor}
        overview={overview}
        colorMode={colorMode}
        onNavigate={setActiveSection}
        onSelectVendor={handleSelectVendor}
        onSelectSite={(siteId) => void handleSelectSite(siteId)}
        onInvestigate={handleInvestigateSyslog}
        onToggleColorMode={() => setColorMode((m) => (m === 'dark' ? 'light' : 'dark'))}
        onToggleToastPopups={() => setToastPopupsEnabled((v) => !v)}
        onLoadSample={() => void handleLoadSample()}
        onRefresh={handleDataChanged}
        onOpenAlertConfig={handleOpenAlertConfig}
        onOpenPasswordModal={() => setShowPasswordModal(true)}
        onLogout={() => void handleLogout()}
      />

      {showPasswordModal && auth.username && (
        <Suspense fallback={null}>
          <AccountPasswordModal
            username={auth.username}
            onClose={() => setShowPasswordModal(false)}
          />
        </Suspense>
      )}

      {showUsersModal && auth.role === 'admin' && (
        <Suspense fallback={null}>
          <UsersManagerModal currentUsername={auth.username} onClose={() => setShowUsersModal(false)} />
        </Suspense>
      )}

      {toastPopupsEnabled && (
        <NotificationToastStack
          vendor={activeVendor}
          overview={overview}
          onViewAlerts={handleOpenAlertConfig}
          onInvestigateSyslog={handleInvestigateSyslog}
          onAnalyzeWithAi={handleAnalyzeEventWithAi}
        />
      )}
    </div>
  );
}

/** O fundo vive fora do shell: o campo de partículas fica atrás de qualquer tela (login, painel, carregando). */
export default function App() {
  return (
    <>
      <ParticleBackground />
      <div className="relative z-[1]">
        <AppShell />
      </div>
    </>
  );
}
