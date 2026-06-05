import { useMemo, useState } from 'react'
import type { CSSProperties, FormEvent, ReactNode } from 'react'
import {
  AlertTriangle,
  BadgeCheck,
  Ban,
  CheckCircle2,
  Clock,
  ExternalLink,
  Fingerprint,
  Globe,
  Info,
  Link2,
  Loader2,
  LockKeyhole,
  Radar,
  Search,
  ShieldCheck,
  ShieldQuestion,
  ShieldX,
  Sparkles,
  TriangleAlert,
} from 'lucide-react'
import { analyzeUrl } from './services/api'
import type { AnalyzeResponse, DomainIntelligence, ScoreEvidence } from './types'

const examples = [
  { label: 'Safe', url: 'https://www.google.com' },
  { label: 'Business', url: 'https://www.microsoft.com' },
  { label: 'Risk sample', url: 'http://login-verify-account-security.example.com/update?session=12345' },
]

const checks = ['URL risk', 'Live page', 'Redirects', 'TLS', 'Forms', 'DNS', 'Brand', 'Headers']

type VerdictTone = 'safe' | 'caution' | 'danger'

function verdict(score: number) {
  if (score >= 75) {
    return {
      label: 'Looks safe',
      tone: 'safe' as VerdictTone,
      icon: ShieldCheck,
      action: 'Safe enough to continue, but only share sensitive info if you expected this page.',
      plain: 'Strong trust signals with no major phishing warnings.',
    }
  }
  if (score >= 45) {
    return {
      label: 'Use caution',
      tone: 'caution' as VerdictTone,
      icon: ShieldQuestion,
      action: 'Verify the sender and domain before typing passwords, bank details, or codes.',
      plain: 'Mixed signals. This might be real, but it needs confirmation first.',
    }
  }
  return {
    label: 'High risk',
    tone: 'danger' as VerdictTone,
    icon: ShieldX,
    action: 'Do not sign in, pay, download files, or share personal information.',
    plain: 'Multiple phishing-risk signals were found.',
  }
}

function toneClasses(tone: VerdictTone) {
  if (tone === 'safe') {
    return {
      panel: 'border-emerald-300 bg-gradient-to-br from-emerald-50 to-white text-emerald-950',
      badge: 'bg-emerald-700 text-white',
      bar: 'bg-emerald-600',
      glow: 'shadow-emerald-100',
      score: '#059669',
      subtle: 'text-emerald-700',
    }
  }
  if (tone === 'caution') {
    return {
      panel: 'border-amber-300 bg-gradient-to-br from-amber-50 to-white text-amber-950',
      badge: 'bg-amber-700 text-white',
      bar: 'bg-amber-500',
      glow: 'shadow-amber-100',
      score: '#d97706',
      subtle: 'text-amber-700',
    }
  }
  return {
    panel: 'border-rose-300 bg-gradient-to-br from-rose-50 to-white text-rose-950',
    badge: 'bg-rose-700 text-white',
    bar: 'bg-rose-600',
    glow: 'shadow-rose-100',
    score: '#e11d48',
    subtle: 'text-rose-700',
  }
}

function valueOf(result: AnalyzeResponse, key: string) {
  const value = result.inspection[key]
  if (value === true) return 'Yes'
  if (value === false) return 'No'
  if (value === null || value === undefined || value === '') return 'Not found'
  return String(value)
}

function domainInfo(result: AnalyzeResponse): DomainIntelligence {
  const value = result.inspection.domain_intelligence
  return value && typeof value === 'object' ? value as DomainIntelligence : {}
}

function riskFactors(result: AnalyzeResponse) {
  const value = result.inspection.risk_factors
  return Array.isArray(value) ? value.map(String) : []
}

function explainRiskFactor(item: string) {
  const explanations: Record<string, string> = {
    suspicious_keywords: 'Uses urgent words like login, verify, account, or security.',
    unreachable: 'The scanner could not load the site.',
    dns_not_resolving: 'The domain does not point to a public server.',
    missing_ns_records: 'Nameserver records look missing or unusual.',
    typosquatting_similarity: 'The domain looks similar to a known brand.',
    brand_impersonation_domain: 'The domain may imitate another company.',
    url_shortener: 'A short link hides the real destination.',
    ip_address_host: 'The link uses a raw IP address.',
    at_symbol: 'The @ symbol can hide the real destination.',
    punycode_hostname: 'The domain may use lookalike characters.',
  }
  return explanations[item] ?? item.replace(/_/g, ' ')
}

function actionSteps(result: AnalyzeResponse) {
  if (result.trust_score >= 75) return ['Check the address bar.', 'Use a password manager.', 'Avoid unexpected downloads.']
  if (result.trust_score >= 45) return ['Do not enter passwords yet.', 'Open the site manually.', 'Confirm the sender.']
  return ['Close the page.', 'Do not share any data.', 'Report the message.']
}

function topFindings(result: AnalyzeResponse) {
  const evidence = result.score_breakdown.evidence ?? []
  const warnings = result.warnings.slice(0, 2).map((warning) => ({
    category: 'warning',
    label: warning,
    severity: 'medium',
    points: 0,
  }))
  return [...evidence.slice(0, 3), ...warnings].slice(0, 4)
}

function yesNo(value: unknown) {
  if (value === true) return 'Yes'
  if (value === false) return 'No'
  if (value === null || value === undefined || value === '') return 'Not found'
  return String(value)
}

function normalizeUrl(rawUrl: string) {
  const trimmed = rawUrl.trim()
  if (!trimmed) return ''
  if (/^https?:\/\//i.test(trimmed)) return trimmed
  return `https://${trimmed}`
}

function domainFromUrl(rawUrl: string) {
  try {
    return new URL(rawUrl).hostname.replace(/^www\./, '')
  } catch {
    return 'Unknown domain'
  }
}

function grade(score: number) {
  if (score >= 90) return 'A'
  if (score >= 75) return 'B'
  if (score >= 60) return 'C'
  if (score >= 45) return 'D'
  return 'F'
}

function formatTime(value: string) {
  try {
    return new Date(value).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  } catch {
    return 'Now'
  }
}

export default function App() {
  const [url, setUrl] = useState(examples[0].url)
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const currentVerdict = useMemo(() => verdict(result?.trust_score ?? 0), [result])
  const targetDomain = useMemo(() => domainFromUrl(normalizeUrl(url)), [url])
  const VerdictIcon = currentVerdict.icon
  const classes = toneClasses(currentVerdict.tone)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setResult(null)

    const normalizedUrl = normalizeUrl(url)
    if (!normalizedUrl) {
      setError('Enter a link to check.')
      return
    }
    setUrl(normalizedUrl)

    setLoading(true)
    try {
      setResult(await analyzeUrl(normalizedUrl))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The scan service is not responding.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="premium-shell h-screen overflow-hidden text-slate-950">
      <div className="mx-auto flex h-full max-w-7xl flex-col px-5 py-4">
        <header className="flex shrink-0 items-center justify-between border-b border-slate-200/80 pb-3">
          <div className="flex items-center gap-3">
            <span className="grid h-10 w-10 place-items-center rounded-xl bg-slate-950 text-white shadow-lg shadow-slate-300">
              <Fingerprint size={22} />
            </span>
            <div>
              <div className="text-lg font-semibold leading-tight">LinkScope</div>
              <div className="text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-500">Phishing Checker</div>
            </div>
          </div>
          <div className="hidden items-center gap-2 rounded-full border border-slate-200 bg-white/85 px-4 py-2 text-sm font-medium text-slate-700 shadow-sm sm:flex" aria-label="Scanner status">
            <span className="h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_0_4px_rgba(16,185,129,0.15)]" />
            <Clock size={16} /> Live scanner online
          </div>
        </header>

        <section className="grid min-h-0 flex-1 gap-4 py-4 lg:grid-cols-[0.78fr_1.22fr]">
          <aside className="min-h-0 space-y-3">
            <div>
              <p className="mb-2 text-xs font-semibold uppercase tracking-[0.2em] text-teal-700">One-page trust report</p>
              <h1 className="text-balance text-3xl font-semibold leading-[0.98] tracking-tight text-slate-950 xl:text-4xl">
                Scan any link.
              </h1>
              <p className="mt-2 max-w-xl text-sm leading-6 text-slate-600">
                Get a clear verdict, trust score, reasons, and next steps on one screen.
              </p>
              <div className="mt-3 flex flex-wrap gap-2 text-xs font-semibold text-slate-600">
                <span className="rounded-full border border-slate-200 bg-white/85 px-3 py-1.5 shadow-sm">8 signal checks</span>
                <span className="rounded-full border border-slate-200 bg-white/85 px-3 py-1.5 shadow-sm">No form submission</span>
              </div>
            </div>

            <form onSubmit={submit} className="rounded-2xl border border-slate-200 bg-white/90 p-3 shadow-xl shadow-slate-200/70 backdrop-blur">
              <div className="flex gap-2">
                <label className="relative min-w-0 flex-1">
                  <span className="sr-only">URL to scan</span>
                  <Link2 className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" size={18} />
                  <input
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                    aria-describedby="target-domain"
                    className="h-12 w-full rounded-xl border border-slate-200 bg-slate-50 pl-10 pr-3 text-sm font-medium outline-none transition placeholder:text-slate-400 focus:border-slate-950 focus:bg-white focus:ring-4 focus:ring-slate-200"
                    placeholder="https://example.com/login"
                    inputMode="url"
                    autoComplete="url"
                  />
                </label>
                <button
                  type="submit"
                  disabled={loading}
                  aria-label={loading ? 'Scanning link' : 'Scan link'}
                  className="inline-flex h-12 shrink-0 items-center justify-center gap-2 rounded-xl bg-slate-950 px-5 text-sm font-semibold text-white shadow-lg shadow-slate-300 transition hover:-translate-y-0.5 hover:bg-slate-800 focus:outline-none focus:ring-4 focus:ring-slate-300 disabled:translate-y-0 disabled:cursor-wait disabled:opacity-70"
                >
                  {loading ? <Loader2 className="animate-spin" size={18} /> : <Search size={18} />}
                  Scan
                </button>
              </div>
              <div id="target-domain" className="mt-2 flex items-center justify-between gap-2 text-xs font-medium text-slate-500">
                <span className="truncate">Target: <span className="font-semibold text-slate-700">{targetDomain}</span></span>
                <span className="shrink-0 rounded-full bg-teal-50 px-2.5 py-1 text-teal-700">Safe inspection</span>
              </div>
              <div className="mt-2 grid gap-2 sm:grid-cols-3">
                {examples.map((example) => (
                  <button
                    key={example.url}
                    type="button"
                    onClick={() => setUrl(example.url)}
                    aria-pressed={url === example.url}
                    className={`min-w-0 rounded-xl border px-2 py-2 text-left transition hover:-translate-y-0.5 hover:border-slate-300 hover:bg-white hover:shadow-sm ${
                      url === example.url ? 'border-slate-950 bg-white shadow-sm' : 'border-slate-200 bg-slate-50'
                    }`}
                  >
                    <span className="block text-[10px] font-bold uppercase tracking-[0.13em] text-slate-500">{example.label}</span>
                    <span className="mt-1 block truncate text-xs font-medium text-slate-700">{example.url}</span>
                  </button>
                ))}
              </div>
            </form>

            {error && (
              <div className="flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm font-medium text-rose-800" role="alert">
                <TriangleAlert size={17} className="mt-0.5 shrink-0" />
                {error}
              </div>
            )}

            <div className="grid grid-cols-2 gap-2">
              {checks.map((check) => (
                <div key={check} className="flex items-center gap-2 rounded-xl border border-slate-200 bg-white/90 px-3 py-1.5 text-sm font-medium text-slate-700 shadow-sm">
                  <CheckCircle2 size={16} className="shrink-0 text-teal-700" />
                  {check}
                </div>
              ))}
            </div>
          </aside>

          <section className="min-h-0 rounded-[1.35rem] border border-slate-200 bg-white/92 p-3 shadow-2xl shadow-slate-300/60 backdrop-blur">
            {!result && !loading && <PreviewPanel />}
            {loading && <LoadingPanel />}
            {result && (
              <div className="grid h-full min-h-0 gap-3 lg:grid-cols-[0.88fr_1.12fr]" aria-live="polite">
                <div className="min-h-0 space-y-2">
                  <section className={`rounded-[1.1rem] border p-3 shadow-xl ${classes.glow} ${classes.panel}`}>
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <span className={`inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-sm font-semibold ${classes.badge}`}>
                          <VerdictIcon size={17} /> {currentVerdict.label}
                        </span>
                        <div className="mt-2 flex items-center gap-3">
                          <div
                            className="score-ring grid h-20 w-20 place-items-center rounded-full p-1"
                            style={{ '--score-value': result.trust_score, '--score-color': classes.score } as CSSProperties}
                          >
                            <div className="grid h-full w-full place-items-center rounded-full bg-white">
                              <span className="text-3xl font-semibold tracking-tight">{result.trust_score}</span>
                            </div>
                          </div>
                          <div>
                            <div className="text-xs font-bold uppercase tracking-[0.18em]">Trust score</div>
                            <div className={`mt-1 text-sm font-semibold ${classes.subtle}`}>Grade {grade(result.trust_score)} • {result.confidence} confidence</div>
                          </div>
                        </div>
                      </div>
                      <div className="rounded-xl border border-white/80 bg-white px-4 py-3 text-right text-slate-900 shadow-sm">
                        <div className="text-xs font-semibold uppercase tracking-[0.12em] text-slate-500">Risk</div>
                        <div className="text-2xl font-semibold">{result.risk_score}</div>
                      </div>
                    </div>
                    <div className="mt-2 h-2.5 overflow-hidden rounded-full bg-white">
                      <div className={`h-full rounded-full ${classes.bar}`} style={{ width: `${result.trust_score}%` }} />
                    </div>
                    <p className="mt-2 text-sm font-semibold leading-5">{currentVerdict.plain}</p>
                    <div className="mt-2 flex items-center gap-2 text-xs font-semibold text-slate-600">
                      <span className="truncate rounded-full bg-white/80 px-2.5 py-1">{domainFromUrl(result.final_url || result.url)}</span>
                      <span className="rounded-full bg-white/80 px-2.5 py-1">{formatTime(result.scanned_at)}</span>
                    </div>
                  </section>

                  <CompactNotice icon={<Ban size={18} />} title="Recommended action" text={currentVerdict.action} tone={currentVerdict.tone} />

                  <section className="rounded-[1rem] border border-slate-200 bg-slate-50/90 p-3 shadow-sm">
                    <div className="mb-1.5 flex items-center gap-2">
                      <span className="grid h-7 w-7 place-items-center rounded-full bg-teal-50 text-teal-700"><Sparkles size={16} /></span>
                      <h2 className="text-sm font-semibold">Do this now</h2>
                    </div>
                    <div className="grid gap-2">
                      {actionSteps(result).map((step, index) => (
                        <div key={step} className="flex items-center gap-2 rounded-xl bg-white px-3 py-1.5 text-sm text-slate-700 shadow-sm">
                          <span className="grid h-5 w-5 shrink-0 place-items-center rounded-full bg-slate-950 text-[11px] font-bold text-white">{index + 1}</span>
                          <span className="truncate">{step}</span>
                        </div>
                      ))}
                    </div>
                  </section>

                  <section className="grid grid-cols-3 gap-2">
                    <MiniMetric icon={<LockKeyhole size={16} />} label="TLS" value={friendlyTls(valueOf(result, 'tls_valid'))} />
                    <MiniMetric icon={<Globe size={16} />} label="Loads" value={valueOf(result, 'reachable')} />
                    <MiniMetric icon={<ExternalLink size={16} />} label="Redirects" value={valueOf(result, 'redirect_count')} />
                  </section>
                </div>

                <div className="grid min-h-0 grid-rows-[auto_auto_1fr] gap-2">
                  <FindingsPanel findings={topFindings(result)} />
                  <ReasonsPanel result={result} />
                  <BottomGrid result={result} />
                </div>
              </div>
            )}
          </section>
        </section>
      </div>
    </main>
  )
}

function PreviewPanel() {
  return (
    <div className="grid h-full gap-4 lg:grid-cols-[0.95fr_1.05fr]">
      <div className="relative overflow-hidden rounded-[1.2rem] bg-slate-950 p-5 text-white shadow-2xl shadow-slate-300">
        <div className="absolute right-[-4rem] top-[-4rem] h-40 w-40 rounded-full bg-teal-400/15" />
        <div className="absolute bottom-[-5rem] left-[-3rem] h-44 w-44 rounded-full bg-blue-400/10" />
        <Radar className="relative mb-6 text-teal-300" size={38} />
        <h2 className="relative text-3xl font-semibold leading-tight">Everything fits on one beautiful page.</h2>
        <p className="relative mt-3 text-sm leading-6 text-slate-300">
          The report shows the verdict, score, action, reasons, warnings, and key technical facts without making people scroll.
        </p>
        <div className="relative mt-5 grid grid-cols-3 gap-2 text-center text-xs font-semibold">
          <div className="rounded-xl bg-white/10 px-2 py-2">Fast</div>
          <div className="rounded-xl bg-white/10 px-2 py-2">Clear</div>
          <div className="rounded-xl bg-white/10 px-2 py-2">Readable</div>
        </div>
      </div>
      <div className="grid gap-3">
        {[
          ['Verdict', 'Safe, caution, or high risk', 'bg-emerald-50 text-emerald-800'],
          ['Action', 'Exactly what to do next', 'bg-blue-50 text-blue-800'],
          ['Reasons', 'Plain-English warnings', 'bg-amber-50 text-amber-800'],
          ['Evidence', 'Only the facts that matter', 'bg-slate-100 text-slate-700'],
        ].map(([title, copy, tone]) => (
          <div key={title} className="rounded-[1rem] border border-slate-200 bg-white p-4 shadow-sm">
            <span className={`rounded-full px-2.5 py-1 text-xs font-bold uppercase tracking-[0.12em] ${tone}`}>{title}</span>
            <div className="mt-1 text-sm text-slate-500">{copy}</div>
          </div>
        ))}
      </div>
    </div>
  )
}

function LoadingPanel() {
  return (
    <div className="grid h-full place-items-center text-center">
      <div>
        <div className="mx-auto grid h-20 w-20 place-items-center rounded-2xl bg-slate-950 text-white shadow-xl shadow-slate-300">
          <Loader2 className="animate-spin" size={38} />
        </div>
        <h2 className="mt-5 text-2xl font-semibold">Inspecting link</h2>
        <p className="mt-2 max-w-md text-slate-600">Checking the destination, domain records, redirects, forms, TLS, and suspicious URL patterns.</p>
        <div className="mt-5 grid grid-cols-3 gap-2 text-xs font-semibold text-slate-600">
          <span className="rounded-full bg-slate-100 px-3 py-2">DNS</span>
          <span className="rounded-full bg-slate-100 px-3 py-2">TLS</span>
          <span className="rounded-full bg-slate-100 px-3 py-2">Forms</span>
        </div>
      </div>
    </div>
  )
}

function CompactNotice({ icon, title, text, tone }: { icon: ReactNode; title: string; text: string; tone: VerdictTone }) {
  const styles = {
    safe: 'border-emerald-200 bg-emerald-50 text-emerald-950',
    caution: 'border-amber-200 bg-amber-50 text-amber-950',
    danger: 'border-rose-200 bg-rose-50 text-rose-950',
  }[tone]
  return (
    <div className={`flex items-start gap-3 rounded-[1rem] border p-3 shadow-sm ${styles}`}>
      <div className="mt-0.5 grid h-8 w-8 shrink-0 place-items-center rounded-full bg-white/75">{icon}</div>
      <div>
        <h2 className="text-sm font-semibold">{title}</h2>
        <p className="mt-1 text-sm leading-5">{text}</p>
      </div>
    </div>
  )
}

function FindingsPanel({ findings }: { findings: ScoreEvidence[] }) {
  return (
    <section className="rounded-[1rem] border border-slate-200 bg-white p-3 shadow-sm">
      <div className="mb-2 flex items-center gap-2">
        <span className="grid h-7 w-7 place-items-center rounded-full bg-amber-50 text-amber-700"><AlertTriangle size={16} /></span>
        <h2 className="text-sm font-semibold">Top findings</h2>
      </div>
      <div className="grid gap-1.5">
        {findings.map((item) => (
          <Finding key={`${item.category}-${item.label}`} item={item} />
        ))}
      </div>
    </section>
  )
}

function Finding({ item }: { item: ScoreEvidence }) {
  const severity = item.severity === 'critical' ? 'High' : item.severity === 'medium' ? 'Medium' : 'Low'
  const style = item.severity === 'critical'
    ? 'border-rose-200 bg-rose-50 text-rose-950'
    : item.severity === 'medium'
      ? 'border-amber-200 bg-amber-50 text-amber-950'
      : 'border-slate-200 bg-slate-50 text-slate-800'
  return (
    <div className={`flex items-center justify-between gap-3 rounded-xl border px-3 py-1.5 shadow-sm ${style}`}>
      <div className="min-w-0">
        <div className="text-[10px] font-bold uppercase tracking-[0.14em] opacity-75">{severity}</div>
        <div className="truncate text-sm font-medium">{item.label}</div>
      </div>
      {item.points > 0 && <div className="shrink-0 text-xs font-bold">+{item.points.toFixed(0)}</div>}
    </div>
  )
}

function ReasonsPanel({ result }: { result: AnalyzeResponse }) {
  const factors = riskFactors(result).slice(0, 3).map(explainRiskFactor)
  const reasons = result.reasons.slice(0, 2)
  return (
    <section className="grid gap-3 md:grid-cols-2">
      <div className="rounded-[1rem] border border-slate-200 bg-slate-50/90 p-2 shadow-sm">
        <div className="mb-2 flex items-center gap-2">
          <span className="grid h-7 w-7 place-items-center rounded-full bg-slate-100 text-slate-600"><Info size={15} /></span>
          <h2 className="text-sm font-semibold">Why</h2>
        </div>
        <ul className="space-y-1.5">
          {reasons.map((reason) => (
            <li key={reason} className="line-clamp-2 rounded-xl bg-white px-3 py-1.5 text-sm text-slate-700 shadow-sm">{reason}</li>
          ))}
        </ul>
      </div>
      <div className="rounded-[1rem] border border-slate-200 bg-slate-50/90 p-2 shadow-sm">
        <div className="mb-2 flex items-center gap-2">
          <span className="grid h-7 w-7 place-items-center rounded-full bg-teal-50 text-teal-700"><BadgeCheck size={15} /></span>
          <h2 className="text-sm font-semibold">Plain English</h2>
        </div>
        <ul className="space-y-1.5">
          {(factors.length ? factors.slice(0, 2) : ['No major named risk factors triggered.']).map((factor) => (
            <li key={factor} className="line-clamp-2 rounded-xl bg-white px-3 py-1.5 text-sm text-slate-700 shadow-sm">{factor}</li>
          ))}
        </ul>
      </div>
    </section>
  )
}

function BottomGrid({ result }: { result: AnalyzeResponse }) {
  const domain = domainInfo(result)
  const warnings = result.warnings.slice(0, 1)
  const positives = result.positives.slice(0, 1)
  return (
    <section className="grid min-h-0 gap-3 md:grid-cols-[1fr_1fr]">
      <div className="rounded-[1rem] border border-slate-200 bg-slate-50/90 p-3 shadow-sm">
        <div className="mb-2 flex items-center gap-2">
          <span className="grid h-7 w-7 place-items-center rounded-full bg-teal-50 text-teal-700"><Sparkles size={15} /></span>
          <h2 className="text-sm font-semibold">Safety signals</h2>
        </div>
        <div className="grid gap-1.5">
          <SignalRow icon={<TriangleAlert size={15} />} label="Warning" value={warnings[0] || 'No major warnings.'} tone="warning" />
          <SignalRow icon={<CheckCircle2 size={15} />} label="Good sign" value={positives[0] || 'No positives found.'} tone="positive" />
        </div>
      </div>
      <div className="rounded-[1rem] border border-slate-200 bg-slate-50/90 p-3 shadow-sm">
        <div className="mb-2 flex items-center gap-2">
          <span className="grid h-7 w-7 place-items-center rounded-full bg-slate-100 text-slate-600"><Globe size={15} /></span>
          <h2 className="text-sm font-semibold">Key facts</h2>
        </div>
        <div className="grid gap-2 text-sm">
          <Fact label="Domain" value={domain.registrable_domain || 'Not found'} />
          <Fact label="DNS" value={yesNo(domain.dns_resolves)} />
          <Fact label="SPF" value={yesNo(domain.has_spf)} />
        </div>
      </div>
    </section>
  )
}

function SignalRow({ icon, label, value, tone }: { icon: ReactNode; label: string; value: string; tone: 'warning' | 'positive' }) {
  const color = tone === 'warning' ? 'text-amber-800' : 'text-teal-800'
  return (
    <div className="rounded-xl bg-white px-2.5 py-1 text-sm shadow-sm">
      <div className={`flex items-center gap-2 ${color}`}>
        {icon}
        <span className="text-xs font-bold uppercase tracking-[0.12em]">{label}</span>
      </div>
      <div className="mt-0.5 truncate text-slate-700">{value}</div>
    </div>
  )
}

function MiniMetric({ icon, label, value }: { icon: ReactNode; label: string; value: string }) {
  return (
    <div className="rounded-[1rem] border border-slate-200 bg-slate-50/90 p-2.5 shadow-sm">
      <div className="flex items-center gap-2 text-slate-500">
        {icon}
        <span className="text-[10px] font-bold uppercase tracking-[0.14em]">{label}</span>
      </div>
      <div className="mt-1 truncate text-sm font-semibold text-slate-950">{value}</div>
    </div>
  )
}

function Fact({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-2 rounded-xl bg-white px-2.5 py-1 text-sm shadow-sm">
      <span className="text-slate-500">{label}</span>
      <span className="truncate text-right font-semibold text-slate-900">{value}</span>
    </div>
  )
}

function friendlyTls(value: string) {
  if (value === 'Yes') return 'Valid'
  if (value === 'No') return 'Invalid'
  return value
}
