import { AlertTriangle, Loader2, ShieldAlert } from 'lucide-react'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { GlassCard } from '../components/GlassCard'
import { RiskBadge } from '../components/RiskBadge'
import { analyzeUrl } from '../services/api'
import type { AnalyzeResponse } from '../types'
import { scoreBar } from '../utils/risk'

const examples = [
  'https://www.google.com',
  'http://login-verify-account-security.example.com/update?session=12345',
  'http://192.168.1.10/paypal/login/verify-account',
]

const featureLabels: Record<string, string> = {
  has_https: 'Uses HTTPS',
  url_length: 'URL length',
  domain_length: 'Domain length',
  num_dots: 'Number of dots',
  num_subdomains: 'Number of subdomains',
  has_ip_address: 'Contains IP address',
  has_at_symbol: 'Contains @ symbol',
  has_suspicious_keyword: 'Contains suspicious keywords',
  num_digits: 'Number of digits',
  num_special_chars: 'Special characters',
  has_url_shortener: 'URL shortening domain',
  num_hyphens: 'Number of hyphens',
  num_query_params: 'Query parameters',
}

export function Analyzer() {
  const [url, setUrl] = useState(examples[0])
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setResult(null)
    if (!url.trim()) {
      setError('Enter a URL to analyze.')
      return
    }
    setLoading(true)
    try {
      setResult(await analyzeUrl(url.trim()))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The analyzer could not reach the backend.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <p className="text-sm font-semibold uppercase tracking-[0.2em] text-cyan-200">URL Analyzer</p>
        <h1 className="mt-3 text-4xl font-semibold text-white">Analyze a URL without visiting it</h1>
      </div>
      <GlassCard>
        <form onSubmit={handleSubmit} className="space-y-5">
          <textarea
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            rows={4}
            className="w-full resize-none rounded-lg border border-cyan-300/20 bg-slate-950/70 p-4 text-base text-white outline-none transition placeholder:text-slate-500 focus:border-cyan-300/70"
            placeholder="Paste a URL here"
          />
          <div className="flex flex-wrap gap-2">
            {examples.map((example) => (
              <button key={example} type="button" onClick={() => setUrl(example)} className="rounded-md border border-white/10 px-3 py-2 text-xs text-slate-300 transition hover:bg-white/10">
                {example}
              </button>
            ))}
          </div>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <p className="inline-flex items-center gap-2 text-sm text-amber-200">
              <AlertTriangle size={16} /> This tool analyzes URL features only. It does not visit the website.
            </p>
            <button type="submit" disabled={loading} className="inline-flex min-w-36 items-center justify-center gap-2 rounded-md bg-cyan-300 px-5 py-3 font-semibold text-slate-950 transition hover:bg-cyan-200 disabled:cursor-wait disabled:opacity-70">
              {loading ? <Loader2 className="animate-spin" size={18} /> : <ShieldAlert size={18} />} Analyze
            </button>
          </div>
        </form>
      </GlassCard>

      {error && <GlassCard className="border-rose-400/30 bg-rose-500/10 text-rose-100">{error}</GlassCard>}

      {!result && !loading && !error && (
        <GlassCard className="text-slate-400">Analysis results will appear here after you submit a URL.</GlassCard>
      )}

      {result && (
        <div className="grid gap-8 lg:grid-cols-[0.95fr_1.05fr]">
          <GlassCard>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <RiskBadge prediction={result.prediction} />
              <span className="rounded-md border border-white/10 px-3 py-1 text-sm text-slate-300">{result.model_source}</span>
            </div>
            <div className="mt-6">
              <div className="flex items-end justify-between">
                <span className="text-sm text-slate-400">Risk score</span>
                <span className="text-5xl font-semibold text-white">{result.risk_score}</span>
              </div>
              <div className="mt-4 h-3 overflow-hidden rounded-full bg-slate-800">
                <div className={`h-full rounded-full bg-gradient-to-r ${scoreBar(result.risk_score)}`} style={{ width: `${result.risk_score}%` }} />
              </div>
            </div>
            <dl className="mt-6 grid grid-cols-2 gap-4">
              <div className="rounded-lg bg-slate-950/45 p-4">
                <dt className="text-sm text-slate-400">Confidence</dt>
                <dd className="mt-1 text-xl font-semibold">{result.confidence}</dd>
              </div>
              <div className="rounded-lg bg-slate-950/45 p-4">
                <dt className="text-sm text-slate-400">Probability</dt>
                <dd className="mt-1 text-xl font-semibold">{(result.probability * 100).toFixed(1)}%</dd>
              </div>
            </dl>
            <ul className="mt-6 space-y-3">
              {result.reasons.map((reason) => (
                <li key={reason} className="rounded-md border border-white/10 bg-white/[0.035] p-3 text-sm text-slate-200">{reason}</li>
              ))}
            </ul>
          </GlassCard>
          <GlassCard>
            <h2 className="text-xl font-semibold text-white">Feature breakdown</h2>
            <div className="mt-5 grid gap-3 sm:grid-cols-2">
              {Object.entries(featureLabels).map(([key, label]) => (
                <div key={key} className="rounded-lg border border-white/10 bg-slate-950/35 p-4">
                  <div className="text-sm text-slate-400">{label}</div>
                  <div className="mt-1 text-2xl font-semibold text-white">{String(result.features[key] ?? 0)}</div>
                </div>
              ))}
            </div>
          </GlassCard>
        </div>
      )}
    </div>
  )
}
