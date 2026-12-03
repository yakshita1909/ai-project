import React, { useEffect, useState } from 'react';
import { RouterProvider, useRouter } from './router';
import { AppLayout } from './components/AppLayout';
import { OverviewPage } from './pages/OverviewPage';
import { NewAnalysisPage } from './pages/NewAnalysisPage';
import { HistoryPage } from './pages/HistoryPage';
import { CasesPage } from './pages/CasesPage';
import { StatusPage } from './pages/StatusPage';
import { InvestigationDetailPage } from './pages/InvestigationDetailPage';
import { NotFoundPage } from './pages/NotFoundPage';
import { LoginPage } from './components/LoginPage';
import { api } from './api/client';
import { AuthStatus } from './api/types';

const AppRoutes: React.FC = () => {
  const { currentPath } = useRouter();

  if (currentPath === '/') {
    return <OverviewPage />;
  }
  if (currentPath === '/new') {
    return <NewAnalysisPage />;
  }
  if (currentPath === '/history') {
    return <HistoryPage />;
  }
  if (currentPath === '/cases') {
    return <CasesPage />;
  }
  if (currentPath === '/status') {
    return <StatusPage />;
  }
  if (currentPath.startsWith('/investigations/')) {
    return <InvestigationDetailPage />;
  }

  return <NotFoundPage />;
};

export const AppContent: React.FC = () => {
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [isCheckingAuth, setIsCheckingAuth] = useState(true);

  const checkAuth = async () => {
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
    } catch (err) {
      console.warn('Auth check error:', err);
    } finally {
      setIsCheckingAuth(false);
    }
  };

  useEffect(() => {
    checkAuth();
    const handleLogout = () => checkAuth();
    window.addEventListener('auth-logout', handleLogout);
    return () => window.removeEventListener('auth-logout', handleLogout);
  }, []);

  if (isCheckingAuth) {
    return null;
  }

  if (authStatus?.auth_enabled && !authStatus.authenticated) {
    return <LoginPage onSuccess={() => checkAuth()} />;
  }

  return (
    <AppLayout authStatus={authStatus} onLogout={() => checkAuth()}>
      <AppRoutes />
    </AppLayout>
  );
};

export const App: React.FC = () => {
  return (
    <RouterProvider>
      <AppContent />
    </RouterProvider>
  );
};

export default App;
