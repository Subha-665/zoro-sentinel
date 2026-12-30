import { Suspense, lazy } from 'react';
import { MotionConfig } from 'framer-motion';
import { BrowserRouter, Route, Routes } from 'react-router-dom';
import {
  AdminRoute,
  GuestOnlyRoute,
  LoadingSpinner,
  ProtectedRoute,
  ToastProvider,
} from './components';
import { AuthProvider } from './contexts/AuthContext';
import { WebSocketProvider } from './contexts/WebSocketContext';
import { AuthLayout, DashboardLayout, PublicLayout } from './layouts';

// Route-level code splitting for optimal initial bundle performance.
const LandingPage = lazy(() =>
  import('./pages/LandingPage').then((m) => ({ default: m.LandingPage })),
);
const LoginPage = lazy(() =>
  import('./pages/LoginPage').then((m) => ({ default: m.LoginPage })),
);
const RegisterPage = lazy(() =>
  import('./pages/RegisterPage').then((m) => ({ default: m.RegisterPage })),
);
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
);
const LoginActivityPage = lazy(() =>
  import('./pages/LoginActivityPage').then((m) => ({ default: m.LoginActivityPage })),
);
const AnomalyDetectionPage = lazy(() =>
  import('./pages/AnomalyDetectionPage').then((m) => ({ default: m.AnomalyDetectionPage })),
);
const KnownDevicesPage = lazy(() =>
  import('./pages/KnownDevicesPage').then((m) => ({ default: m.KnownDevicesPage })),
);
const NotificationsPage = lazy(() =>
  import('./pages/NotificationsPage').then((m) => ({ default: m.NotificationsPage })),
);
const AlertsPage = lazy(() =>
  import('./pages/AlertsPage').then((m) => ({ default: m.AlertsPage })),
);
const AdminAlertsPage = lazy(() =>
  import('./pages/AdminAlertsPage').then((m) => ({ default: m.AdminAlertsPage })),
);
const AiAssistantPage = lazy(() =>
  import('./pages/AiAssistantPage').then((m) => ({ default: m.AiAssistantPage })),
);
const ThreatMapPage = lazy(() =>
  import('./pages/ThreatMapPage').then((m) => ({ default: m.ThreatMapPage })),
);
const ReportsPage = lazy(() =>
  import('./pages/ReportsPage').then((m) => ({ default: m.ReportsPage })),
);
const AdminSimulatorPage = lazy(() =>
  import('./pages/AdminSimulatorPage').then((m) => ({ default: m.AdminSimulatorPage })),
);
const AdminAnalyticsPage = lazy(() =>
  import('./pages/AdminAnalyticsPage').then((m) => ({ default: m.AdminAnalyticsPage })),
);
const AccountSettingsPage = lazy(() =>
  import('./pages/AccountSettingsPage').then((m) => ({ default: m.AccountSettingsPage })),
);
const AdminUsersPage = lazy(() =>
  import('./pages/AdminUsersPage').then((m) => ({ default: m.AdminUsersPage })),
);
const AdminActivityPage = lazy(() =>
  import('./pages/AdminActivityPage').then((m) => ({ default: m.AdminActivityPage })),
);
const AdminMlPage = lazy(() =>
  import('./pages/AdminMlPage').then((m) => ({ default: m.AdminMlPage })),
);
const SystemHealthPage = lazy(() =>
  import('./pages/SystemHealthPage').then((m) => ({ default: m.SystemHealthPage })),
);
const NotFoundPage = lazy(() =>
  import('./pages/NotFoundPage').then((m) => ({ default: m.NotFoundPage })),
);

function RouteFallback() {
  return (
    <div className="flex min-h-[55vh] flex-col items-center justify-center gap-3">
      <LoadingSpinner size="lg" label="Loading view" />
      <p className="text-xs uppercase tracking-[0.18em] text-[#8995A5]">Loading…</p>
    </div>
  );
}

export function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ToastProvider>
        <AuthProvider>
          <WebSocketProvider>
            <BrowserRouter>
              <Suspense fallback={<RouteFallback />}>
                <Routes>
                  <Route element={<PublicLayout />}>
                    <Route path="/" element={<LandingPage />} />
                    <Route path="*" element={<NotFoundPage />} />
                  </Route>

                  <Route element={<GuestOnlyRoute />}>
                    <Route element={<AuthLayout />}>
                      <Route path="/login" element={<LoginPage />} />
                      <Route path="/register" element={<RegisterPage />} />
                    </Route>
                  </Route>

                  <Route element={<ProtectedRoute />}>
                    <Route element={<DashboardLayout />}>
                      <Route path="/dashboard" element={<DashboardPage />} />
                      <Route path="/activity" element={<LoginActivityPage />} />
                      <Route path="/anomalies" element={<AnomalyDetectionPage />} />
                      <Route path="/alerts" element={<AlertsPage />} />
                      <Route path="/notifications" element={<NotificationsPage />} />
                      <Route path="/devices" element={<KnownDevicesPage />} />
                      <Route path="/threat-map" element={<ThreatMapPage />} />
                      <Route path="/assistant" element={<AiAssistantPage />} />
                      <Route path="/reports" element={<ReportsPage />} />
                      <Route path="/settings" element={<AccountSettingsPage />} />

                      <Route element={<AdminRoute />}>
                        <Route path="/admin" element={<AdminUsersPage />} />
                        <Route path="/admin/activity" element={<AdminActivityPage />} />
                        <Route path="/admin/alerts" element={<AdminAlertsPage />} />
                        <Route path="/admin/analytics" element={<AdminAnalyticsPage />} />
                        <Route path="/admin/simulator" element={<AdminSimulatorPage />} />
                        <Route path="/admin/ml" element={<AdminMlPage />} />
                        <Route path="/admin/system" element={<SystemHealthPage />} />
                      </Route>
                    </Route>
                  </Route>
                </Routes>
              </Suspense>
            </BrowserRouter>
          </WebSocketProvider>
        </AuthProvider>
      </ToastProvider>
    </MotionConfig>
  );
}

export default App;
