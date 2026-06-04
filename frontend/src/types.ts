export type Prediction = 'Likely Legitimate' | 'Suspicious' | 'Likely Phishing'

export interface AnalyzeResponse {
  url: string
  prediction: Prediction
  risk_score: number
  confidence: 'Low' | 'Medium' | 'High'
  probability: number
  features: Record<string, number>
  reasons: string[]
  model_source: string
  disclaimer: string
}

export interface HealthResponse {
  status: string
  model_loaded: boolean
  model_source: string
}
