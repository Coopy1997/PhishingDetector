import type { Prediction } from '../types'
import { riskColor } from '../utils/risk'

export function RiskBadge({ prediction }: { prediction: Prediction }) {
  return <span className={`inline-flex rounded-md border px-3 py-1 text-sm font-semibold ${riskColor(prediction)}`}>{prediction}</span>
}
