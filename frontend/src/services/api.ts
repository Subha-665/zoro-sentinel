import axios, { AxiosError, type InternalAxiosRequestConfig } from 'axios';
import type {
  ActivityQueryParams,
  ActivitySummaryResponse,
  KnownDeviceListResponse,
  LoginEventAdmin,
  LoginEventDetailAdmin,
  LoginEventPublic,
  PaginatedEventsResponse,
} from '../types/activity';
import type { AdminOverviewResponse, SystemHealthResponse } from '../types/admin';
import type {
  AnomalyAssessmentAdmin,
  AnomalyAssessmentPublic,
  AnomalyQueryParams,
  AnomalySummaryResponse,
  MlMetricsResponse,
  MlStatusResponse,
  PaginatedAnomaliesResponse,
} from '../types/anomaly';
import type { ApiStatusResponse, HealthResponse, RootInfoResponse } from '../types/api';
import type {
  AdminUserListResponse,
  AuthSessionResponse,
  LoginPayload,
  MessageResponse,
  RegisterPayload,
  RegisterResponse,
  SessionListResponse,
  User,
} from '../types/auth';
import type {
  AlertQueryParams,
  AlertSummaryResponse,
  MfaEnrollResponse,
  MfaRecoveryCodesResponse,
  MfaStatusResponse,
  NotificationPublic,
  PaginatedAlertsResponse,
  PaginatedAuditLogsResponse,
  PaginatedNotificationsResponse,
  SecurityAlertAdmin,
  SecurityAlertPublic,
  UnreadCountResponse,
} from '../types/realtime';
import type {
  AdvancedAnalyticsResponse,
  AiChatResponse,
  AiExplainResponse,
  AiHistoryResponse,
  AiStatusResponse,
  GeoActivityResponse,
  ReportPreviewResponse,
  ReportType,
  ReportTypeInfo,
  SimulatorRunResponse,
  SimulatorScenarioInfo,
} from '../types/phase7';
import { APP_CONFIG } from '../utils/constants';

const CSRF_COOKIE_NAME = 'zs_csrf_token';
const CSRF_HEADER_NAME = 'X-CSRF-Token';

// Stored strictly in memory (never localStorage/sessionStorage).
let inMemoryCsrfToken: string | null = null;
let refreshPromise: Promise<boolean> | null = null;
let onSessionExpiredCallback: (() => void) | null = null;

interface RetryableRequestConfig extends InternalAxiosRequestConfig {
  _retry?: boolean;
  _skipAuthRefresh?: boolean;
}

export function setSessionExpiredHandler(handler: (() => void) | null): void {
  onSessionExpiredCallback = handler;
}

function readCsrfCookie(): string | null {
  if (typeof document === 'undefined') return null;
  const match = document.cookie.match(
    new RegExp(`(?:^|;\\s*)${CSRF_COOKIE_NAME}=([^;]+)`),
  );
  return match ? decodeURIComponent(match[1]) : null;
}

function getCsrfToken(): string | null {
  return inMemoryCsrfToken ?? readCsrfCookie();
}

export function clearInMemoryCsrf(): void {
  inMemoryCsrfToken = null;
}

export const apiClient = axios.create({
  baseURL: APP_CONFIG.apiBaseUrl,
  timeout: 10000,
  withCredentials: true,
  headers: {
    Accept: 'application/json',
    'Content-Type': 'application/json',
  },
});

const NO_REFRESH_PATHS = [
  '/api/v1/auth/login',
  '/api/v1/auth/register',
  '/api/v1/auth/refresh',
  '/api/v1/auth/logout',
];

apiClient.interceptors.request.use((config) => {
  const method = (config.method || 'get').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    const csrf = getCsrfToken();
    if (csrf) {
      config.headers.set(CSRF_HEADER_NAME, csrf);
    }
  }
  return config;
});

async function executeSingleFlightRefresh(): Promise<boolean> {
  if (!getCsrfToken()) {
    // No CSRF cookie/token means no browser session is established.
    return false;
  }
  if (!refreshPromise) {
    refreshPromise = (async () => {
      try {
        const resp = await apiClient.post<AuthSessionResponse>(
          '/api/v1/auth/refresh',
          {},
          { _skipAuthRefresh: true } as RetryableRequestConfig,
        );
        const headerToken = resp.headers?.[CSRF_HEADER_NAME.toLowerCase()];
        if (typeof headerToken === 'string' && headerToken) {
          inMemoryCsrfToken = headerToken;
        }
        return true;
      } catch {
        clearInMemoryCsrf();
        return false;
      } finally {
        refreshPromise = null;
      }
    })();
  }
  return refreshPromise;
}

apiClient.interceptors.response.use(
  (response) => {
    const headerToken = response.headers?.[CSRF_HEADER_NAME.toLowerCase()];
    if (typeof headerToken === 'string' && headerToken) {
      inMemoryCsrfToken = headerToken;
    }
    return response;
  },
  async (error: AxiosError) => {
    const original = error.config as RetryableRequestConfig | undefined;
    const status = error.response?.status;
    const url = original?.url ?? '';

    const shouldSkip =
      !original ||
      original._retry ||
      original._skipAuthRefresh ||
      status !== 401 ||
      NO_REFRESH_PATHS.some((path) => url.includes(path));

    if (shouldSkip) {
      return Promise.reject(error);
    }

    // Attempt one single-flight refresh; retry original request at most once.
    original._retry = true;
    const refreshed = await executeSingleFlightRefresh();
    if (refreshed) {
      return apiClient.request(original);
    }

    onSessionExpiredCallback?.();
    return Promise.reject(error);
  },
);

export function extractApiErrorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const axiosErr = error as AxiosError<{ error?: { message?: string } }>;
    if (axiosErr.response?.status === 429) {
      return (
        axiosErr.response.data?.error?.message ||
        'Too many login attempts. Please wait briefly before trying again.'
      );
    }
    if (axiosErr.response?.data?.error?.message) {
      return axiosErr.response.data.error.message;
    }
    if (axiosErr.code === 'ECONNABORTED') {
      return 'Backend request timed out. Confirm the API server is running on port 8000.';
    }
    if (!axiosErr.response) {
      const target = APP_CONFIG.apiBaseUrl || window.location.origin;
      return `Unable to reach backend via ${target}. Start the FastAPI server on port 8000.`;
    }
    return `Server responded with status ${axiosErr.response.status}.`;
  }
  return 'An unexpected network error occurred.';
}

// Phase 1 Foundation Endpoints
export async function getRootInfo(signal?: AbortSignal): Promise<RootInfoResponse> {
  const response = await apiClient.get<RootInfoResponse>('/', { signal });
  return response.data;
}

export async function getHealthStatus(signal?: AbortSignal): Promise<HealthResponse> {
  const response = await apiClient.get<HealthResponse>('/health', { signal });
  return response.data;
}

export async function getApiStatus(signal?: AbortSignal): Promise<ApiStatusResponse> {
  const response = await apiClient.get<ApiStatusResponse>('/api/v1/status', { signal });
  return response.data;
}

// Phase 2 Authentication & Session Endpoints
export async function registerAccount(payload: RegisterPayload): Promise<RegisterResponse> {
  const response = await apiClient.post<RegisterResponse>('/api/v1/auth/register', payload);
  return response.data;
}

export async function loginAccount(payload: LoginPayload): Promise<AuthSessionResponse> {
  const response = await apiClient.post<AuthSessionResponse>('/api/v1/auth/login', payload);
  return response.data;
}

export async function logoutAccount(): Promise<MessageResponse> {
  try {
    const response = await apiClient.post<MessageResponse>('/api/v1/auth/logout', {});
    return response.data;
  } finally {
    clearInMemoryCsrf();
  }
}

export async function fetchCurrentUser(signal?: AbortSignal): Promise<User> {
  const response = await apiClient.get<User>('/api/v1/auth/me', { signal });
  return response.data;
}

export async function fetchActiveSessions(signal?: AbortSignal): Promise<SessionListResponse> {
  const response = await apiClient.get<SessionListResponse>('/api/v1/auth/sessions', { signal });
  return response.data;
}

export async function revokeSession(sessionId: string): Promise<MessageResponse> {
  const response = await apiClient.delete<MessageResponse>(`/api/v1/auth/sessions/${sessionId}`);
  return response.data;
}

// Phase 2 Admin RBAC Endpoints
export async function fetchAdminUsers(signal?: AbortSignal): Promise<AdminUserListResponse> {
  const response = await apiClient.get<AdminUserListResponse>('/api/v1/admin/users', { signal });
  return response.data;
}

export async function updateAdminUserStatus(userId: string, isActive: boolean): Promise<User> {
  const response = await apiClient.patch<User>(`/api/v1/admin/users/${userId}/status`, {
    is_active: isActive,
  });
  return response.data;
}

// Phase 3 Login Activity Monitoring Endpoints
function cleanParams(params: ActivityQueryParams): Record<string, string | number> {
  const cleaned: Record<string, string | number> = {};
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      cleaned[key] = typeof value === 'string' ? value.trim() : value;
    }
  });
  return cleaned;
}

export async function fetchMyActivity(
  params: ActivityQueryParams,
  signal?: AbortSignal,
): Promise<PaginatedEventsResponse<LoginEventPublic>> {
  const response = await apiClient.get<PaginatedEventsResponse<LoginEventPublic>>(
    '/api/v1/activity/me',
    { params: cleanParams(params), signal },
  );
  return response.data;
}

export interface SummaryDateParams {
  days?: number;
  start_date?: string;
  end_date?: string;
}

function cleanSummaryParams(params: number | SummaryDateParams): Record<string, string | number> {
  if (typeof params === 'number') return { days: params };
  const cleaned: Record<string, string | number> = {};
  if (params.days !== undefined) cleaned.days = params.days;
  if (params.start_date) cleaned.start_date = params.start_date;
  if (params.end_date) cleaned.end_date = params.end_date;
  return cleaned;
}

export async function fetchMyActivitySummary(
  params: number | SummaryDateParams = 30,
  signal?: AbortSignal,
): Promise<ActivitySummaryResponse> {
  const response = await apiClient.get<ActivitySummaryResponse>(
    '/api/v1/activity/me/summary',
    { params: cleanSummaryParams(params), signal },
  );
  return response.data;
}

export async function fetchMyKnownDevices(
  signal?: AbortSignal,
): Promise<KnownDeviceListResponse> {
  const response = await apiClient.get<KnownDeviceListResponse>(
    '/api/v1/activity/me/devices',
    { signal },
  );
  return response.data;
}

export async function fetchAdminActivity(
  params: ActivityQueryParams,
  signal?: AbortSignal,
): Promise<PaginatedEventsResponse<LoginEventAdmin>> {
  const response = await apiClient.get<PaginatedEventsResponse<LoginEventAdmin>>(
    '/api/v1/admin/activity',
    { params: cleanParams(params), signal },
  );
  return response.data;
}

export async function fetchAdminActivitySummary(
  params: number | SummaryDateParams = 30,
  signal?: AbortSignal,
): Promise<ActivitySummaryResponse> {
  const response = await apiClient.get<ActivitySummaryResponse>(
    '/api/v1/admin/activity/summary',
    { params: cleanSummaryParams(params), signal },
  );
  return response.data;
}

export async function fetchAdminActivityDetail(
  eventId: string,
  signal?: AbortSignal,
): Promise<LoginEventDetailAdmin> {
  const response = await apiClient.get<LoginEventDetailAdmin>(
    `/api/v1/admin/activity/${eventId}`,
    { signal },
  );
  return response.data;
}

// Phase 4 Anomaly Detection & Admin ML Monitoring Endpoints
function cleanAnomalyParams(params: AnomalyQueryParams): Record<string, string | number> {
  const cleaned: Record<string, string | number> = {};
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      cleaned[key] = typeof value === 'string' ? value.trim() : value;
    }
  });
  return cleaned;
}

export async function fetchMyAnomalies(
  params: AnomalyQueryParams,
  signal?: AbortSignal,
): Promise<PaginatedAnomaliesResponse<AnomalyAssessmentPublic>> {
  const response = await apiClient.get<PaginatedAnomaliesResponse<AnomalyAssessmentPublic>>(
    '/api/v1/anomalies/me',
    { params: cleanAnomalyParams(params), signal },
  );
  return response.data;
}

export async function fetchMyAnomalySummary(
  params: number | SummaryDateParams = 30,
  signal?: AbortSignal,
): Promise<AnomalySummaryResponse> {
  const response = await apiClient.get<AnomalySummaryResponse>(
    '/api/v1/anomalies/me/summary',
    { params: cleanSummaryParams(params), signal },
  );
  return response.data;
}

export async function fetchMyAnomalyDetail(
  assessmentId: string,
  signal?: AbortSignal,
): Promise<AnomalyAssessmentPublic> {
  const response = await apiClient.get<AnomalyAssessmentPublic>(
    `/api/v1/anomalies/me/${assessmentId}`,
    { signal },
  );
  return response.data;
}

export async function fetchAdminAnomalies(
  params: AnomalyQueryParams,
  signal?: AbortSignal,
): Promise<PaginatedAnomaliesResponse<AnomalyAssessmentAdmin>> {
  const response = await apiClient.get<PaginatedAnomaliesResponse<AnomalyAssessmentAdmin>>(
    '/api/v1/admin/anomalies',
    { params: cleanAnomalyParams(params), signal },
  );
  return response.data;
}

export async function fetchAdminAnomalySummary(
  params: number | SummaryDateParams = 30,
  signal?: AbortSignal,
): Promise<AnomalySummaryResponse> {
  const response = await apiClient.get<AnomalySummaryResponse>(
    '/api/v1/admin/anomalies/summary',
    { params: cleanSummaryParams(params), signal },
  );
  return response.data;
}

export async function fetchAdminOverview(signal?: AbortSignal): Promise<AdminOverviewResponse> {
  const response = await apiClient.get<AdminOverviewResponse>('/api/v1/admin/overview', { signal });
  return response.data;
}

export async function fetchAdminSystemHealth(
  signal?: AbortSignal,
): Promise<{ data: SystemHealthResponse; latencyMs: number }> {
  const start = performance.now();
  const response = await apiClient.get<SystemHealthResponse>('/api/v1/admin/system/health', {
    signal,
  });
  return {
    data: response.data,
    latencyMs: Math.round(performance.now() - start),
  };
}

export async function fetchAdminMlStatus(signal?: AbortSignal): Promise<MlStatusResponse> {
  const response = await apiClient.get<MlStatusResponse>('/api/v1/admin/ml/status', { signal });
  return response.data;
}

export async function fetchAdminMlMetrics(signal?: AbortSignal): Promise<MlMetricsResponse> {
  const response = await apiClient.get<MlMetricsResponse>('/api/v1/admin/ml/metrics', { signal });
  return response.data;
}

// Phase 6 Real-Time Alerts, Notifications, Audit Logs, Bulk Sessions & TOTP MFA
export async function revokeOtherSessions(): Promise<MessageResponse> {
  const response = await apiClient.delete<MessageResponse>('/api/v1/auth/sessions/other');
  return response.data;
}

export async function revokeAllSessions(): Promise<MessageResponse> {
  const response = await apiClient.delete<MessageResponse>('/api/v1/auth/sessions/all');
  return response.data;
}

export async function verifyMfaLoginChallenge(code: string): Promise<AuthSessionResponse> {
  const response = await apiClient.post<AuthSessionResponse>(
    '/api/v1/auth/mfa/verify',
    { code },
    { _skipAuthRefresh: true } as RetryableRequestConfig,
  );
  return response.data;
}

export async function fetchMfaStatus(signal?: AbortSignal): Promise<MfaStatusResponse> {
  const response = await apiClient.get<MfaStatusResponse>('/api/v1/auth/mfa/status', { signal });
  return response.data;
}

export async function enrollMfa(): Promise<MfaEnrollResponse> {
  const response = await apiClient.post<MfaEnrollResponse>('/api/v1/auth/mfa/enroll');
  return response.data;
}

export async function confirmMfaEnrollment(code: string): Promise<MfaRecoveryCodesResponse> {
  const response = await apiClient.post<MfaRecoveryCodesResponse>('/api/v1/auth/mfa/confirm', {
    code,
  });
  return response.data;
}

export async function disableMfaAccount(code: string): Promise<MessageResponse> {
  const response = await apiClient.post<MessageResponse>('/api/v1/auth/mfa/disable', { code });
  return response.data;
}

export async function regenerateMfaRecoveryCodes(code: string): Promise<MfaRecoveryCodesResponse> {
  const response = await apiClient.post<MfaRecoveryCodesResponse>(
    '/api/v1/auth/mfa/recovery-codes',
    { code },
  );
  return response.data;
}

function cleanAlertParams(params: AlertQueryParams): Record<string, string | number> {
  const cleaned: Record<string, string | number> = {};
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && String(value).trim() !== '') {
      cleaned[key] = typeof value === 'string' ? value.trim() : value;
    }
  });
  return cleaned;
}

export async function fetchMyNotifications(
  params: { page?: number; page_size?: number; unread_only?: boolean } = {},
  signal?: AbortSignal,
): Promise<PaginatedNotificationsResponse> {
  const response = await apiClient.get<PaginatedNotificationsResponse>('/api/v1/notifications', {
    params,
    signal,
  });
  return response.data;
}

export async function fetchUnreadNotificationCount(
  signal?: AbortSignal,
): Promise<UnreadCountResponse> {
  const response = await apiClient.get<UnreadCountResponse>('/api/v1/notifications/unread-count', {
    signal,
  });
  return response.data;
}

export async function markNotificationRead(notificationId: string): Promise<NotificationPublic> {
  const response = await apiClient.patch<NotificationPublic>(
    `/api/v1/notifications/${notificationId}/read`,
  );
  return response.data;
}

export async function markAllNotificationsRead(): Promise<{ updated: number }> {
  const response = await apiClient.post<{ updated: number }>('/api/v1/notifications/read-all');
  return response.data;
}

export async function fetchMyAlerts(
  params: AlertQueryParams,
  signal?: AbortSignal,
): Promise<PaginatedAlertsResponse<SecurityAlertPublic>> {
  const response = await apiClient.get<PaginatedAlertsResponse<SecurityAlertPublic>>(
    '/api/v1/alerts/me',
    { params: cleanAlertParams(params), signal },
  );
  return response.data;
}

export async function fetchMyAlertDetail(
  alertId: string,
  signal?: AbortSignal,
): Promise<SecurityAlertPublic> {
  const response = await apiClient.get<SecurityAlertPublic>(`/api/v1/alerts/me/${alertId}`, {
    signal,
  });
  return response.data;
}

export async function fetchAdminAlerts(
  params: AlertQueryParams,
  signal?: AbortSignal,
): Promise<PaginatedAlertsResponse<SecurityAlertAdmin>> {
  const response = await apiClient.get<PaginatedAlertsResponse<SecurityAlertAdmin>>(
    '/api/v1/admin/alerts',
    { params: cleanAlertParams(params), signal },
  );
  return response.data;
}

export async function fetchAdminAlertSummary(
  signal?: AbortSignal,
): Promise<AlertSummaryResponse> {
  const response = await apiClient.get<AlertSummaryResponse>('/api/v1/admin/alerts/summary', {
    signal,
  });
  return response.data;
}

export async function acknowledgeAdminAlert(alertId: string): Promise<SecurityAlertAdmin> {
  const response = await apiClient.patch<SecurityAlertAdmin>(
    `/api/v1/admin/alerts/${alertId}/acknowledge`,
  );
  return response.data;
}

export async function resolveAdminAlert(alertId: string): Promise<SecurityAlertAdmin> {
  const response = await apiClient.patch<SecurityAlertAdmin>(
    `/api/v1/admin/alerts/${alertId}/resolve`,
  );
  return response.data;
}

export async function fetchAdminAuditLogs(
  params: { page?: number; page_size?: number; action_type?: string } = {},
  signal?: AbortSignal,
): Promise<PaginatedAuditLogsResponse> {
  const response = await apiClient.get<PaginatedAuditLogsResponse>('/api/v1/admin/audit-logs', {
    params,
    signal,
  });
  return response.data;
}

// Phase 7: AI Threat Analyst, Threat Map, PDF Reports, Simulator & Advanced Analytics
export async function fetchAiStatus(signal?: AbortSignal): Promise<AiStatusResponse> {
  const response = await apiClient.get<AiStatusResponse>('/api/v1/ai/status', { signal });
  return response.data;
}

export async function explainAssessmentWithAi(
  assessmentId: string,
  payload: { use_external_ai: boolean; consent_acknowledged: boolean },
): Promise<AiExplainResponse> {
  const response = await apiClient.post<AiExplainResponse>(
    `/api/v1/ai/explain/assessment/${assessmentId}`,
    payload,
  );
  return response.data;
}

export async function explainAlertWithAi(
  alertId: string,
  payload: { use_external_ai: boolean; consent_acknowledged: boolean },
): Promise<AiExplainResponse> {
  const response = await apiClient.post<AiExplainResponse>(
    `/api/v1/ai/explain/alert/${alertId}`,
    payload,
  );
  return response.data;
}

export async function fetchAiHistory(signal?: AbortSignal): Promise<AiHistoryResponse> {
  const response = await apiClient.get<AiHistoryResponse>('/api/v1/ai/history', { signal });
  return response.data;
}

export async function clearAiHistory(): Promise<MessageResponse> {
  const response = await apiClient.delete<MessageResponse>('/api/v1/ai/history');
  return response.data;
}

export async function sendAiChatMessage(payload: {
  message: string;
  use_external_ai: boolean;
  consent_acknowledged: boolean;
}): Promise<AiChatResponse> {
  const response = await apiClient.post<AiChatResponse>('/api/v1/ai/chat', payload);
  return response.data;
}

export async function fetchMyGeoActivity(
  params: { days?: number; risk_level?: string },
  signal?: AbortSignal,
): Promise<GeoActivityResponse> {
  const response = await apiClient.get<GeoActivityResponse>('/api/v1/geo/activity', {
    params,
    signal,
  });
  return response.data;
}

export async function fetchAdminGeoActivity(
  params: { days?: number; risk_level?: string },
  signal?: AbortSignal,
): Promise<GeoActivityResponse> {
  const response = await apiClient.get<GeoActivityResponse>('/api/v1/admin/geo/activity', {
    params,
    signal,
  });
  return response.data;
}

export async function fetchReportTypes(
  signal?: AbortSignal,
): Promise<{ reports: ReportTypeInfo[] }> {
  const response = await apiClient.get<{ reports: ReportTypeInfo[] }>('/api/v1/reports/types', {
    signal,
  });
  return response.data;
}

export async function previewReport(payload: {
  report_type: ReportType;
  start_date: string;
  end_date: string;
}): Promise<ReportPreviewResponse> {
  const response = await apiClient.post<ReportPreviewResponse>('/api/v1/reports/generate', {
    ...payload,
    preview_only: true,
  });
  return response.data;
}

export async function downloadPdfReport(payload: {
  report_type: ReportType;
  start_date: string;
  end_date: string;
}): Promise<{ blob: Blob; filename: string }> {
  const response = await apiClient.post<Blob>(
    '/api/v1/reports/generate',
    { ...payload, preview_only: false },
    { responseType: 'blob' },
  );
  const disp = String(response.headers['content-disposition'] || '');
  const match = /filename="?([^"]+)"?/i.exec(disp);
  const filename = match ? match[1] : `zoro-sentinel-${payload.report_type}.pdf`;
  return { blob: response.data, filename };
}

export async function fetchSimulatorScenarios(
  signal?: AbortSignal,
): Promise<SimulatorScenarioInfo[]> {
  const response = await apiClient.get<SimulatorScenarioInfo[]>(
    '/api/v1/admin/simulator/scenarios',
    { signal },
  );
  return response.data;
}

export async function runSimulatorScenario(
  scenarioId: string,
  customOverrides?: Record<string, number>,
): Promise<SimulatorRunResponse> {
  const response = await apiClient.post<SimulatorRunResponse>('/api/v1/admin/simulator/run', {
    scenario_id: scenarioId,
    custom_overrides: customOverrides ?? null,
  });
  return response.data;
}

export async function fetchAdminAnalytics(
  days = 30,
  signal?: AbortSignal,
): Promise<AdvancedAnalyticsResponse> {
  const response = await apiClient.get<AdvancedAnalyticsResponse>('/api/v1/admin/analytics', {
    params: { days },
    signal,
  });
  return response.data;
}
