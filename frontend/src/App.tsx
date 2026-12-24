import React, { useState, useEffect } from 'react';
import { Sidebar, NavTab } from './components/layout/Sidebar';
import { Header } from './components/layout/Header';
import { LoginPage } from './pages/LoginPage';
import { URLWarningModal } from './pages/URLWarningModal';
import { api, UNAUTHORIZED_EVENT } from './api/client';
import { DashboardMetrics, SessionState, UserSession } from './types';

const DashboardPage = React.lazy(() => import('./pages/DashboardPage').then(m => ({ default: m.DashboardPage })));
const EmployeeManagementPage = React.lazy(() => import('./pages/EmployeeManagementPage').then(m => ({ default: m.EmployeeManagementPage })));
const MonitoringCenterPage = React.lazy(() => import('./pages/MonitoringCenterPage').then(m => ({ default: m.MonitoringCenterPage })));
const ThreatDetectionPage = React.lazy(() => import('./pages/ThreatDetectionPage').then(m => ({ default: m.ThreatDetectionPage })));
const DLPPage = React.lazy(() => import('./pages/DLPPage').then(m => ({ default: m.DLPPage })));
const IncidentResponsePage = React.lazy(() => import('./pages/IncidentResponsePage').then(m => ({ default: m.IncidentResponsePage })));
const EmployeeDashboardPage = React.lazy(() => import('./pages/EmployeeDashboardPage').then(m => ({ default: m.EmployeeDashboardPage })));
const ReportsPage = React.lazy(() => import('./pages/ReportsPage').then(m => ({ default: m.ReportsPage })));
const NotificationsPage = React.lazy(() => import('./pages/NotificationsPage').then(m => ({ default: m.NotificationsPage })));
const SettingsPage = React.lazy(() => import('./pages/SettingsPage').then(m => ({ default: m.SettingsPage })));
const ForensicsPage = React.lazy(() => import('./pages/ForensicsPage').then(m => ({ default: m.ForensicsPage })));
const FileAnalysisPage = React.lazy(() => import('./pages/FileAnalysisPage').then(m => ({ default: m.FileAnalysisPage })));
const NetworkAnomalyPage = React.lazy(() => import('./pages/NetworkAnomalyPage').then(m => ({ default: m.NetworkAnomalyPage })));
const SystemStatusPage = React.lazy(() => import('./pages/SystemStatusPage').then(m => ({ default: m.SystemStatusPage })));
const BlocklistPage = React.lazy(() => import('./pages/BlocklistPage').then(m => ({ default: m.BlocklistPage })));
const ZetarisPage = React.lazy(() => import('./pages/ZetarisPage').then(m => ({ default: m.ZetarisPage })));
const AdministrationPage = React.lazy(() => import('./pages/AdministrationPage').then(m => ({ default: m.AdministrationPage })));
const SocOperationsPage = React.lazy(() => import('./pages/SocOperationsPage').then(m => ({ default: m.SocOperationsPage })));
const AdminDashboardPage = React.lazy(() => import('./pages/AdminDashboardPage').then(m => ({ default: m.AdminDashboardPage })));

export function App() {
  const [currentUser, setCurrentUser] = useState<UserSession | null>(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [currentTab, setCurrentTab] = useState<NavTab>('overview');
  const [metrics, setMetrics] = useState<DashboardMetrics | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [isMobileSidebarOpen, setIsMobileSidebarOpen] = useState(false);

  // A session that exists but still owes MFA or a password change; shown on the sign-in screen.
  const [pendingSession, setPendingSession] = useState<SessionState | null>(null);

  const landingTab = (user: UserSession): NavTab =>
    user.role === 'Employee' ? 'employee_dashboard' : user.role === 'Super Admin' || user.role === 'Security Administrator' ? 'admin_overview' : 'overview';

  const applySession = (state: SessionState | null) => {
    if (state && state.mfa_state === 'ok' && !state.must_change_password) {
      setPendingSession(null);
      setCurrentUser(state.user);
      setCurrentTab(landingTab(state.user));
    } else {
      setCurrentUser(null);
      setPendingSession(state);
    }
  };

  // The session lives in an HttpOnly cookie; ask the server whether we still have one.
  useEffect(() => {
    api.getMe().then(applySession).catch(() => applySession(null)).finally(() => setAuthChecking(false));
  }, []);

  // Any 401 elsewhere in the app means the session ended: return to sign-in.
  useEffect(() => {
    const onUnauthorized = () => { setMetrics(null); setCurrentUser(null); setPendingSession(null); };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  useEffect(() => {
    if (!currentUser || currentUser.role === 'Employee') return;
    let active = true;
    const update = () => {
      if (document.hidden) return;
      api.getDashboardMetrics().then(data => { if (active) setMetrics(data); })
        .catch(() => { if (active) setMetrics(null); });
    };
    update();
    const timer = setInterval(update, 30000);
    return () => { active = false; clearInterval(timer); };
  }, [currentUser]);

  const handleLoginSuccess = (user: UserSession) => {
    setPendingSession(null);
    setCurrentUser(user);
    setCurrentTab(landingTab(user));
  };

  const handleLogout = async () => {
    try {
      await api.logout();
    } catch (err) {
      console.warn('Logout API warning:', err);
    } finally {
      setCurrentUser(null);
      setPendingSession(null);
      setMetrics(null);
      setCurrentTab('overview');
    }
  };

  const handleSelectIncidentFromStream = (id: string) => {
    setSelectedIncidentId(id);
    setCurrentTab('soc_analyst');
  };

  const handleNavigateToForensics = (id: string) => {
    setSelectedIncidentId(id);
    setCurrentTab('forensics');
  };

  // Smart global search handler for header
  const handleGlobalSearch = (query: string) => {
    if (currentUser?.role === 'Employee') return;
    const q = query.toLowerCase().trim();
    if (!q) return;
    if (q.includes('phish') || q.includes('mail')) {
      setCurrentTab('threats_phishing');
    } else if (q.includes('url') || q.includes('web') || q.includes('browser')) {
      setCurrentTab('monitoring_web');
    } else if (q.includes('emp') || q.includes('user') || q.includes('staff')) {
      setCurrentTab('employees');
    } else if (q.includes('secret') || q.includes('dlp') || q.includes('token') || q.includes('key')) {
      setCurrentTab('secrets');
    } else if (q.includes('inc') || q.includes('alert')) {
      setSelectedIncidentId(null);
      setCurrentTab('incidents');
    } else if (q.includes('rep') || q.includes('audit')) {
      setCurrentTab('reports');
    } else if (q.includes('notif') || q.includes('sms')) {
      setCurrentTab('notifications');
    } else if (q.includes('set') || q.includes('config')) {
      setCurrentTab('settings');
    } else if (q.includes('forensic')) {
      setCurrentTab('forensics');
    }
  };

  if (authChecking) {
    return (
      <div className="min-h-screen bg-slate-950 flex flex-col items-center justify-center text-white">
        <div className="w-8 h-8 border-2 border-sky-500 border-t-transparent rounded-full animate-spin mb-3" />
        <p className="text-xs font-mono text-slate-400">Verifying CYBERSHIELD Enterprise Security Session...</p>
      </div>
    );
  }

  // If user is not authenticated, render LoginPage (Screen 1)
  if (!currentUser) {
    return <LoginPage resume={pendingSession} onLoginSuccess={handleLoginSuccess} />;
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col font-sans text-slate-900 dark:text-slate-100 antialiased transition-colors duration-200">
      <div className="flex flex-1 relative">
        {/* Modern Themed SOC Sidebar */}
        <Sidebar
          currentTab={currentTab}
          onSelectTab={(tab) => { setSelectedIncidentId(null); setCurrentTab(tab); }}
          openIncidentsCount={metrics?.open_investigations ?? 0}
          userRole={currentUser.role}
          userName={currentUser.name}
          onLogout={handleLogout}
          isOpenMobile={isMobileSidebarOpen}
          onCloseMobile={() => setIsMobileSidebarOpen(false)}
        />

        {/* Main Operational Stage */}
        <div className="flex-1 flex flex-col min-w-0 overflow-hidden">
          {/* SOC Top Navigation Header with Light/Dark Switcher */}
          <Header
            currentUser={currentUser}
            openInvestigationsCount={metrics?.open_investigations ?? 0}
            onLogout={handleLogout}
            onToggleSidebar={() => setIsMobileSidebarOpen(!isMobileSidebarOpen)}
            onSearch={handleGlobalSearch}
            onOpenProfileSettings={() => setCurrentTab('settings')}
          />

          {/* Active View Content (13 Mockup Screens) */}
          <main className="flex-1 p-4 sm:p-6 lg:p-8 overflow-y-auto bg-slate-50 dark:bg-slate-950 transition-colors">
            <React.Suspense fallback={<p role="status" className="text-sm">Loading view…</p>}>
            {/* Screen 2: Dashboard (SOC / Admin) */}
            {(currentTab === 'overview' || currentTab === 'dashboard') && (
              <DashboardPage metrics={metrics}
                onNavigateToTab={setCurrentTab}
                onSelectIncident={handleSelectIncidentFromStream}
              />
            )}

            {/* Screen 3: Employee Management */}
            {currentTab === 'employees' && <EmployeeManagementPage />}

            {/* Screen 4: Monitoring Center (Web Activity, Email, Files, Sources) */}
            {currentTab === 'monitoring_web' && <MonitoringCenterPage key="web" initialSubTab="web" onSelectIncident={handleSelectIncidentFromStream} />}
            {currentTab === 'monitoring_email' && <MonitoringCenterPage key="email" initialSubTab="email" onSelectIncident={handleSelectIncidentFromStream} />}
            {currentTab === 'monitoring_file' && <MonitoringCenterPage key="files" initialSubTab="files" onSelectIncident={handleSelectIncidentFromStream} />}
            {currentTab === 'monitoring' && <MonitoringCenterPage key="sources" initialSubTab="sources" onSelectIncident={handleSelectIncidentFromStream} />}

            {/* Screen 5: Threat Detection (Phishing Email, URL Scanner, File, Network) */}
            {currentTab === 'threats_phishing' && <ThreatDetectionPage initialSubTab="phishing" />}
            {currentTab === 'threats_url' && <ThreatDetectionPage initialSubTab="url" />}
            {currentTab === 'threats_files' && <FileAnalysisPage />}
            {currentTab === 'threats_network' && <NetworkAnomalyPage />}
            {currentTab === 'threats' && <ThreatDetectionPage initialSubTab="phishing" />}

            {/* Screen 6: Secret Detection (DLP) */}
            {(currentTab === 'secrets' || currentTab === 'dlp') && <DLPPage />}

            {/* Screen 7: URL Warning Page (Employee View) */}
            {currentTab === 'url_warning' && (
              <URLWarningModal
                employeeEmail={currentUser.email}
                onSafeReturn={() => setCurrentTab('overview')}
                onClose={() => setCurrentTab('overview')}
              />
            )}

            {/* Screen 8: SOC Analyst - Incident Detail */}
            {(currentTab === 'incidents' || currentTab === 'soc_analyst' || currentTab === 'incident_detail') && (
              <IncidentResponsePage
                currentUser={currentUser}
                selectedIncidentId={selectedIncidentId}
                onNavigateToForensics={handleNavigateToForensics}
                onNavigateToTab={setCurrentTab}
              />
            )}

            {/* Screen 9: Employee Dashboard (Personalized for Rahul Kumar / Employee) */}
            {(currentTab === 'employee_dashboard' || currentTab === 'employee_portal') && (
              <EmployeeDashboardPage
                currentUser={currentUser}
                onNavigateToTab={setCurrentTab}
              />
            )}

            {/* Screen 11: Reports & Analytics */}
            {currentTab === 'reports' && <ReportsPage />}

            {/* Screen 12: Notifications */}
            {currentTab === 'notifications' && <NotificationsPage currentUser={currentUser} />}

            {/* Screen 13: Settings */}
            {currentTab === 'settings' && (
              <SettingsPage
                currentUser={currentUser}
                onUpdateUser={setCurrentUser}
              />
            )}

            {/* Digital Forensics Page */}
            {currentTab === 'forensics' && (
              <ForensicsPage initialIncidentId={selectedIncidentId} />
            )}

            {/* Blocklist: proposals, approvals and firewall feeds */}
            {currentTab === 'blocklist' && <BlocklistPage currentUser={currentUser} />}

            {currentTab === 'admin_overview' && <AdminDashboardPage onNavigateToTab={setCurrentTab} />}

            {currentTab === 'soc_ops' && <SocOperationsPage currentUser={currentUser} onSelectIncident={handleSelectIncidentFromStream} />}

            {currentTab === 'administration' && <AdministrationPage currentUser={currentUser} />}

            {currentTab === 'zetaris' && <ZetarisPage currentUser={currentUser} onNavigateToTab={setCurrentTab} />}

            {/* System Status Diagnostic Page */}
            {currentTab === 'system' && <SystemStatusPage />}
            </React.Suspense>
          </main>
        </div>
      </div>

    </div>
  );
}

export default App;

