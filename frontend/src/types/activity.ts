export type LoginStatusType = 'success' | 'failed' | 'rate_limited' | 'logout' | 'revoked';
export type DeviceCategory = 'desktop' | 'mobile' | 'tablet' | 'bot' | 'unknown';

export interface DistributionItem {
  name: string;
  count: number;
}

export interface TimelinePoint {
  date: string;
  success: number;
  failed: number;
  other: number;
}

export interface LoginBehaviorFeatures {
  failed_attempts_last_5_minutes: number;
  failed_attempts_last_15_minutes: number;
  failed_attempts_last_60_minutes: number;
  login_hour_utc: number;
  day_of_week_utc: number;
  is_new_device: number;
  is_new_ip: number;
  seconds_since_last_success: number | null;
  distinct_ips_last_24h: number;
  distinct_devices_last_24h: number;
  recent_success_count_24h: number;
  recent_failed_count_24h: number;
  has_history: boolean;
}

export interface LoginEventPublic {
  id: string;
  event_type: string;
  login_status: LoginStatusType | string;
  ip_address: string;
  ip_scope: string;
  browser: string;
  browser_version: string;
  operating_system: string;
  device_type: DeviceCategory | string;
  country: string;
  city: string;
  location_approximate: boolean;
  is_new_device: boolean;
  is_new_ip: boolean;
  failed_attempts_last_5_minutes: number;
  failed_attempts_last_15_minutes: number;
  login_hour_utc: number;
  created_at: string;
  assessment_id?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  detection_source?: string | null;
}

export interface LoginEventAdmin extends LoginEventPublic {
  user_id: string | null;
  user_email: string | null;
  user_full_name: string | null;
  failure_reason: string | null;
  user_agent: string;
  latitude: number | null;
  longitude: number | null;
  session_id: string | null;
  request_id: string | null;
}

export interface LoginEventDetailAdmin extends LoginEventAdmin {
  features: LoginBehaviorFeatures;
}

export interface PaginatedEventsResponse<T> {
  events: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface KnownDevicePublic {
  id: string;
  device_label: string;
  browser: string;
  operating_system: string;
  device_type: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface KnownDeviceListResponse {
  devices: KnownDevicePublic[];
  total: number;
}

export interface ActivitySummaryResponse {
  total_attempts: number;
  successful_logins: number;
  failed_logins: number;
  rate_limited_attempts: number;
  new_devices_detected: number;
  known_devices_count: number;
  last_successful_login: string | null;
  status_breakdown: DistributionItem[];
  timeline: TimelinePoint[];
  device_distribution: DistributionItem[];
  browser_distribution: DistributionItem[];
  hour_distribution?: DistributionItem[];
  day_of_week_distribution?: DistributionItem[];
}

export interface ActivityQueryParams {
  page?: number;
  page_size?: number;
  login_status?: string;
  device_type?: string;
  browser?: string;
  start_date?: string;
  end_date?: string;
  search?: string;
  sort_order?: 'asc' | 'desc';
}
