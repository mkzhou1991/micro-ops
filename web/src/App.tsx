import { useEffect } from 'react';
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ApiError } from './api/client';
import { AuthProvider, useAuth } from './hooks/useAuth';
import { ToastProvider } from './components/Toast';
import Layout from './components/Layout';
import { EmptyState } from './components/ui';
import { Link } from 'react-router-dom';

import SetupPage from './pages/SetupPage';
import LoginPage from './pages/LoginPage';
import DashboardPage from './pages/DashboardPage';
import MetricsPage from './pages/MetricsPage';
import HostsPage from './pages/HostsPage';
import HostDetailPage from './pages/HostDetailPage';
import NetworkPage from './pages/NetworkPage';
import AlertsPage from './pages/AlertsPage';
import AlertDetailPage from './pages/AlertDetailPage';
import ThreatsPage from './pages/ThreatsPage';
import ProbesPage from './pages/ProbesPage';
import RunbooksPage from './pages/RunbooksPage';
import BatchPage from './pages/BatchPage';
import JobsPage from './pages/JobsPage';
import SshPage from './pages/SshPage';
import BackupPage from './pages/BackupPage';
import AuditPage from './pages/AuditPage';
import IamPage from './pages/IamPage';
import SelfMonPage from './pages/SelfMonPage';
import SettingsPage from './pages/SettingsPage';
import AiPage from './pages/AiPage';
import TimelinePage from './pages/TimelinePage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: (failureCount, error) => {
        if (error instanceof ApiError) {
          if (error.status >= 400 && error.status < 500) return false;
          if (error.code === 'ai_disabled') return false;
        }
        return failureCount < 1;
      },
      refetchOnWindowFocus: false,
      staleTime: 5_000,
    },
    mutations: { retry: false },
  },
});

function BootScreen({ label = '正在验证会话…' }: { label?: string }) {
  return (
    <div className="boot-screen" role="status" aria-live="polite">
      <div className="brand-mark" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
          <rect x="3" y="4" width="18" height="6" rx="2" />
          <rect x="3" y="14" width="18" height="6" rx="2" />
          <path d="M7 7h.01M7 17h.01M12 7h5M12 17h5" />
        </svg>
      </div>
      <div className="boot-text">
        <b>MicroOps 微管</b>
        <span><span className="spinner" aria-hidden="true" /> {label}</span>
      </div>
    </div>
  );
}

function RequireAuth() {
  const { loading, user } = useAuth();
  const location = useLocation();
  if (loading) return <BootScreen />;
  if (!user) return <Navigate to="/login" replace state={{ from: { pathname: location.pathname, search: location.search } }} />;
  return <Outlet />;
}

function ScrollToTop() {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
}

function NotFoundPage() {
  return (
    <div className="card" style={{ marginTop: 12 }}>
      <EmptyState
        title="页面不存在"
        description="你访问的地址不在 MicroOps 控制台中。可以返回总览，或检查链接是否已更新。"
        action={(
          <>
            <Link to="/" className="btn primary">返回总览</Link>
            <Link to="/hosts" className="btn">主机与接入</Link>
          </>
        )}
      />
    </div>
  );
}

function AppRoutes() {
  return (
    <Routes>
      <Route path="/setup" element={<SetupPage />} />
      <Route path="/login" element={<LoginPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<Layout />}>
          <Route index element={<DashboardPage />} />
          <Route path="observability" element={<MetricsPage />} />
          <Route path="alerts" element={<AlertsPage />} />
          <Route path="alerts/:id" element={<AlertDetailPage />} />
          <Route path="threats" element={<ThreatsPage />} />
          <Route path="timeline" element={<TimelinePage />} />
          <Route path="hosts" element={<HostsPage />} />
          <Route path="hosts/:id" element={<HostDetailPage />} />
          <Route path="network" element={<NetworkPage />} />
          <Route path="probes" element={<ProbesPage />} />
          <Route path="runbooks" element={<RunbooksPage />} />
          <Route path="batch" element={<BatchPage />} />
          <Route path="jobs" element={<JobsPage />} />
          <Route path="ssh" element={<SshPage />} />
          <Route path="backup" element={<BackupPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="iam" element={<IamPage />} />
          <Route path="selfmon" element={<SelfMonPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="ai" element={<AiPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Route>
      </Route>
    </Routes>
  );
}

export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ToastProvider>
        <AuthProvider>
          <BrowserRouter>
            <ScrollToTop />
            <AppRoutes />
          </BrowserRouter>
        </AuthProvider>
      </ToastProvider>
    </QueryClientProvider>
  );
}
