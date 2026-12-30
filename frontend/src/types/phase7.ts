export interface StructuredThreatExplanation {
  incident_summary: string;
  observed_signals: string[];
  benign_explanations: string[];
  security_concerns: string[];
  limitations: string[];
  recommended_actions: string[];
  investigation_steps: string[];
}

export interface AiStatusResponse {
  enabled: boolean;
  external_ai_configured: boolean;
  active_mode: 'gemini' | 'local_fallback';
  model_name: string | null;
  timeout_seconds: number;
  privacy_disclosure: string;
  cost_notice: string;
}

export interface AiExplainResponse {
  analysis_id: string;
  target_type: 'assessment' | 'alert';
  target_id: string;
  provider: 'gemini' | 'local_fallback';
  model_name: string;
  external_data_sent: boolean;
  sanitized_fields_sent: string[];
  explanation: StructuredThreatExplanation;
  created_at: string;
}

export interface EvidenceReference {
  kind: 'login_event' | 'assessment' | 'alert' | 'device';
  id: string;
  label: string;
  link: string;
}

export interface AiChatMessagePublic {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  provider: string;
  evidence_refs: EvidenceReference[];
  created_at: string;
}

export interface AiChatResponse {
  user_message: AiChatMessagePublic;
  assistant_message: AiChatMessagePublic;
  verified_facts: Record<string, unknown>;
  external_data_sent: boolean;
}

export interface AiHistoryResponse {
  messages: AiChatMessagePublic[];
  total: number;
}

export interface GeoActivityPoint {
  event_id: string;
  login_status: string;
  risk_level: string | null;
  risk_score: number | null;
  country: string;
  city: string;
  latitude: number;
  longitude: number;
  masked_ip: string;
  browser: string;
  operating_system: string;
  device_type: string;
  created_at: string;
  approximate: boolean;
}

export interface GeoCountrySummary {
  country: string;
  total: number;
  successful: number;
  failed: number;
  high_risk: number;
}

export interface ImpossibleTravelAdvisory {
  advisory_only: boolean;
  from_event_id: string;
  to_event_id: string;
  from_location: string;
  to_location: string;
  distance_km: number;
  time_diff_hours: number;
  estimated_speed_kmh: number;
  message: string;
  disclaimer: string;
}

export interface GeoActivityResponse {
  scope: 'personal' | 'platform';
  geoip_configured: boolean;
  total_events_inspected: number;
  located_events_count: number;
  unlocated_events_count: number;
  points: GeoActivityPoint[];
  country_summary: GeoCountrySummary[];
  impossible_travel_advisories: ImpossibleTravelAdvisory[];
  disclaimer: string;
}

export type ReportType =
  | 'personal_security'
  | 'login_activity'
  | 'anomaly_detection'
  | 'security_alerts'
  | 'admin_overview'
  | 'ml_evaluation';

export interface ReportTypeInfo {
  report_type: ReportType;
  title: string;
  description: string;
  admin_only: boolean;
}

export interface ReportPreviewResponse {
  report_type: ReportType;
  title: string;
  start_date: string;
  end_date: string;
  metrics: Record<string, string | number>;
  row_count: number;
  truncated: boolean;
}

export interface SimulatorScenarioInfo {
  scenario_id: string;
  label: string;
  category: string;
  description: string;
  features: Record<string, number>;
  geo_note: string | null;
  badge: 'SIMULATION';
}

export interface SimulatorRunResponse {
  badge: 'SIMULATION';
  run_id: string;
  scenario_id: string;
  scenario_label: string;
  synthetic_features: Record<string, number>;
  ml_anomaly_index: number | null;
  rule_based_score: number;
  hybrid_risk_score: number;
  risk_level: string;
  detection_source: string;
  reason_codes: string[];
  explanations: Array<{
    reason_code: string;
    explanation: string;
    severity?: string;
    limitation?: string;
  }>;
  policy_recommendation: string;
  policy_mode: string;
  limitations: string[];
  geo_advisory: string | null;
  created_at: string;
}

export interface NamedCount {
  name: string;
  count: number;
}

export interface DateTrendPoint {
  date: string;
  success: number;
  failed: number;
  low: number;
  medium: number;
  high: number;
}

export interface AdvancedAnalyticsResponse {
  start_date: string;
  end_date: string;
  total_login_attempts: number;
  successful_logins: number;
  failed_logins: number;
  auth_success_rate_pct: number | null;
  new_device_events: number;
  new_device_rate_pct: number | null;
  ml_available: boolean;
  model_version: string | null;
  total_users: number;
  mfa_enabled_users: number;
  mfa_enrollment_rate_pct: number | null;
  detection_source_distribution: NamedCount[];
  alert_severity_distribution: NamedCount[];
  incident_resolution_stats: NamedCount[];
  hour_distribution: NamedCount[];
  day_of_week_distribution: NamedCount[];
  daily_trends: DateTrendPoint[];
  disclaimer: string;
}
