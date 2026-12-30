export interface RootInfoResponse {
  service: string;
  tagline: string;
  version: string;
  phase: string;
  environment: string;
  docs_url: string;
  health_url: string;
  api_status_url: string;
}

export interface DatabaseHealth {
  backend: string;
  connected: boolean;
  error: string | null;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  timestamp: string;
  database: DatabaseHealth;
}

export interface ModuleStatus {
  name: string;
  phase: string;
  status: string;
}

export interface ApiStatusResponse {
  service: string;
  tagline: string;
  api_version: string;
  app_version: string;
  phase: string;
  environment: string;
  status: string;
  uptime_seconds: number;
  timestamp: string;
  database: DatabaseHealth;
  cors_origins_configured: number;
  modules: ModuleStatus[];
}
