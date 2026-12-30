export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH';

export interface ExplanationItem {
  reason_code: string;
  explanation: string;
  evidence: Record<string, unknown>;
  severity: 'info' | 'low' | 'medium' | 'high';
  limitation: string;
}

export interface RiskDistributionItem {
  name: string;
  count: number;
}

export interface RiskTrendPoint {
  date: string;
  avg_risk_score: number;
  high_risk_count: number;
  total_count: number;
}

export interface AnomalyAssessmentPublic {
  id: string;
  login_event_id: string;
  model_version: string;
  feature_schema_version: string;
  normalized_ml_score: number | null;
  rule_based_score: number;
  final_risk_score: number;
  risk_level: RiskLevel | string;
  is_anomaly: boolean;
  detection_source: string;
  reason_codes: string[];
  explanations: ExplanationItem[];
  assessment_status: string;
  processing_time_ms: number;
  created_at: string;
  login_status: string | null;
  browser: string | null;
  operating_system: string | null;
  device_type: string | null;
  ip_address: string | null;
  country: string | null;
  city: string | null;
}

export interface AnomalyAssessmentAdmin extends AnomalyAssessmentPublic {
  user_id: string | null;
  user_email: string | null;
  raw_anomaly_score: number | null;
  feature_snapshot: Record<string, unknown>;
}

export interface PaginatedAnomaliesResponse<T> {
  assessments: T[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface AnomalySummaryResponse {
  total_assessed: number;
  low_risk_count: number;
  medium_risk_count: number;
  high_risk_count: number;
  anomaly_count: number;
  average_risk_score: number;
  latest_assessment: AnomalyAssessmentPublic | null;
  risk_distribution: RiskDistributionItem[];
  detection_source_distribution: RiskDistributionItem[];
  risk_trend: RiskTrendPoint[];
}

export interface MlStatusResponse {
  available: boolean;
  detection_mode: string;
  model_version: string | null;
  algorithm: string | null;
  feature_schema_version: string;
  trained_at: string | null;
  dataset_provenance: string | null;
  training_samples: number | null;
  validation_samples: number | null;
  test_samples: number | null;
  configuration: Record<string, unknown>;
  score_calibration: Record<string, number>;
  load_error: string | null;
  detection_source_distribution: RiskDistributionItem[];
  limitations: string;
}

export interface MlMetricsResponse {
  available: boolean;
  model_version: string | null;
  dataset_provenance: string | null;
  evaluation: {
    evaluated_at?: string;
    evaluation_note?: string;
    threshold_used?: {
      ml_anomaly_threshold: number;
      rule_baseline_threshold: number;
      hybrid_low_max: number;
    };
    isolation_forest?: MetricBlock;
    rule_based_baseline?: MetricBlock;
    hybrid_risk_engine?: MetricBlock;
    special_slices?: {
      legitimate_unusual: SliceMetrics;
      cold_start: SliceMetrics;
    };
  };
}

export interface MetricBlock {
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  false_positive_rate: number;
  false_negative_rate: number;
  roc_auc: number | null;
  pr_auc: number | null;
  confusion_matrix: { tn: number; fp: number; fn: number; tp: number };
  sample_count: number;
}

export interface SliceMetrics {
  sample_count: number;
  isolation_forest_fpr: number;
  hybrid_fpr: number;
  rule_baseline_fpr: number;
}

export interface AnomalyQueryParams {
  page?: number;
  page_size?: number;
  risk_level?: string;
  detection_source?: string;
  start_date?: string;
  end_date?: string;
  search?: string;
  sort_by?: 'created_at' | 'final_risk_score';
  sort_order?: 'asc' | 'desc';
}
