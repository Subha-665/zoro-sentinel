import type { DatabaseHealth } from './api';

export interface AdminOverviewResponse {
  total_users: number;
  active_users: number;
  inactive_users: number;
  admin_count: number;
}

export interface MlHealthInfo {
  available: boolean;
  detection_mode: string;
  model_version: string | null;
  feature_schema_version: string;
}

export interface TelemetryCountsInfo {
  total_login_events: number;
  total_assessments: number;
  total_known_devices: number;
}

export interface SystemHealthResponse {
  api_status: string;
  app_version: string;
  environment: string;
  timestamp: string;
  database: DatabaseHealth;
  ml_model: MlHealthInfo;
  telemetry: TelemetryCountsInfo;
}
