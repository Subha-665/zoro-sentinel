export type AlertSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'open' | 'acknowledged' | 'resolved';
export type ConnectionState = 'connecting' | 'connected' | 'disconnected';

export interface SecurityEventEnvelope {
  event_id: string;
  event_type:
    | 'connection_established'
    | 'heartbeat'
    | 'pong'
    | 'security_alert_created'
    | 'security_alert_updated'
    | 'notification_created'
    | 'notification_read'
    | 'login_activity_updated'
    | 'anomaly_assessment_created'
    | 'session_revoked'
    | string;
  timestamp: string;
  severity: string;
  payload: Record<string, unknown>;
}

export interface SeverityCount {
  name: string;
  count: number;
}

export interface SecurityAlertPublic {
  id: string;
  login_event_id: string | null;
  assessment_id: string | null;
  alert_type: string;
  severity: AlertSeverity | string;
  title: string;
  description: string;
  reason_codes: string[];
  status: AlertStatus | string;
  created_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
}

export interface SecurityAlertAdmin extends SecurityAlertPublic {
  user_id: string | null;
  user_email: string | null;
  resolved_by: string | null;
  deduplication_key: string;
}

export interface PaginatedAlertsResponse<T> {
  alerts: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface AlertSummaryResponse {
  total_alerts: intLike;
  open_alerts: intLike;
  acknowledged_alerts: intLike;
  resolved_alerts: intLike;
  severity_distribution: SeverityCount[];
}

type intLike = number;

export interface NotificationPublic {
  id: string;
  alert_id: string;
  title: string;
  message: string;
  severity: AlertSeverity | string;
  is_read: boolean;
  created_at: string;
  read_at: string | null;
}

export interface PaginatedNotificationsResponse {
  notifications: NotificationPublic[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface UnreadCountResponse {
  unread_count: number;
}

export interface AlertQueryParams {
  page?: number;
  page_size?: number;
  severity?: string;
  status?: string;
  start_date?: string;
  end_date?: string;
  search?: string;
  sort_order?: 'asc' | 'desc';
}

export interface MfaStatusResponse {
  enabled: boolean;
  recovery_codes_remaining: number;
  enrolled_at: string | null;
}

export interface MfaEnrollResponse {
  secret: string;
  provisioning_uri: string;
  qr_code_svg: string;
  note: string;
}

export interface MfaRecoveryCodesResponse {
  message: string;
  recovery_codes: string[];
  warning: string;
}

export interface AuditLogPublic {
  id: string;
  actor_user_id: string | null;
  action_type: string;
  target_resource: string;
  metadata_json: Record<string, unknown>;
  request_id: string | null;
  outcome: string;
  created_at: string;
}

export interface PaginatedAuditLogsResponse {
  logs: AuditLogPublic[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}
