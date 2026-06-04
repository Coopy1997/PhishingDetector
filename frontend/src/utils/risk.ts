import type { Prediction } from '../types'

export function riskColor(prediction: Prediction) {
  if (prediction === 'Likely Legitimate') return 'text-emerald-200 bg-emerald-500/15 border-emerald-400/35'
  if (prediction === 'Suspicious') return 'text-amber-200 bg-amber-500/15 border-amber-400/35'
  return 'text-rose-200 bg-rose-500/15 border-rose-400/35'
}

export function scoreBar(score: number) {
  if (score < 30) return 'from-emerald-400 to-cyan-300'
  if (score < 60) return 'from-amber-300 to-orange-400'
  return 'from-rose-400 to-red-500'
}
