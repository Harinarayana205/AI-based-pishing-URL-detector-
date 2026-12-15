export type PageKey =
  | 'dashboard'
  | 'scanner'
  | 'history'
  | 'analytics'
  | 'model-info'
  | 'about'
  | 'result';

export interface DashboardStats {
  total_scans: number;
  phishing_count: number;
  lower_risk_count: number;
  today_scans: number;
  date: string;
}

export interface ExtractedFeature {
  key: string;
  name: string;
  value: string | number;
  explanation: string;
  status: 'Suspicious Indicator Detected' | 'Informational' | 'Nominal';
}

export interface SuspiciousIndicator {
  indicator_name: string;
  detected_value: string;
  status: string;
  explanation: string;
  security_relevance: string;
}

export interface ScanRecord {
  id: number;
  submitted_url: string;
  domain: string;
  hostname: string;
  protocol?: string;
  prediction: 'Potentially Phishing' | 'Lower Risk' | 'Invalid URL';
  risk_score: number;
  model_probability: number | null;
  extracted_features: ExtractedFeature[];
  suspicious_indicators: SuspiciousIndicator[];
  model_name: string;
  model_version?: string;
  analysis_method?: 'Random Forest' | 'Heuristic Analysis';
  scan_timestamp: string;
  scan_date: string;
  scan_time: string;
}

export interface DailyActivityPoint {
  date: string;
  total: number;
  phishing: number;
  lower_risk: number;
}

export interface CumulativeScanPoint {
  date: string;
  cumulative_total: number;
}

export interface AnalyticsData extends DashboardStats {
  average_risk_score: number;
  prediction_distribution: {
    'Potentially Phishing': number;
    'Lower Risk': number;
  };
  daily_activity: DailyActivityPoint[];
  cumulative_scans: CumulativeScanPoint[];
}

export interface ModelMetadata {
  trained: boolean;
  demonstration_mode: boolean;
  model_name: string;
  model_version: string;
  algorithm: string;
  dataset_source: string;
  dataset_description: string;
  dataset_size: number;
  num_features: number;
  training_date: string;
  split_ratio: string;
  train_samples: number;
  test_samples: number;
  metrics?: {
    metrics_available: boolean;
    accuracy: number | null;
    precision: number | null;
    recall: number | null;
    f1_score: number | null;
    confusion_matrix: {
      tn: number;
      fp: number;
      fn: number;
      tp: number;
    } | null;
    disclaimer: string | null;
  };
  limitations: string[];
}
