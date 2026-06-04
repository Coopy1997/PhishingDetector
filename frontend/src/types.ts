export type Prediction = 'Likely Legitimate' | 'Suspicious' | 'Likely Phishing'

export interface AnalyzeResponse {
  url: string
  final_url?: string | null
  prediction: Prediction
  trust_score: number
  risk_score: number
  confidence: 'Low' | 'Medium' | 'High'
  probability: number
  features: Record<string, number>
  inspection: Record<string, unknown>
  reasons: string[]
  warnings: string[]
  positives: string[]
  model_source: string
  summary: string
}

export interface DomainIntelligence {
  domain?: string
  registrable_domain?: string
  dns_resolves?: boolean
  mx_records?: string[]
  ns_records?: string[]
  has_spf?: boolean
  has_dmarc?: boolean
  rdap_available?: boolean
  domain_age_days?: number | null
  suspicious_brand_similarity?: string[]
}

export interface HealthResponse {
  status: string
  model_loaded: boolean
  model_source: string
}
