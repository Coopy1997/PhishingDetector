import { useEffect, useMemo, useState } from 'react'
import type { CSSProperties, FormEvent, ReactNode } from 'react'
import {
  CheckCircle2,
  ChevronDown,
  Clock,
  ExternalLink,
  Fingerprint,
  Globe,
  Link2,
  Loader2,
  LockKeyhole,
  Search,
  ShieldCheck,
  ShieldQuestion,
  ShieldX,
  TriangleAlert,
  X,
} from 'lucide-react'
import { analyzeUrl } from './services/api'
import type { AnalyzeResponse, DomainIntelligence, ScoreEvidence } from './types'

const examples = [
  { label: 'Safe example', url: 'https://www.google.com' },
  { label: 'Company site', url: 'https://www.microsoft.com' },
  { label: 'Risky example', url: 'http://login-verify-account-security.example.com/update?session=12345' },
]

const checks = ['Website address', 'Secure connection', 'Can the site load?', 'Known warning words', 'Redirects', 'Forms', 'Domain records', 'Brand lookalikes']

type VerdictTone = 'safe' | 'caution' | 'danger'

function verdict(score: number) {
  if (score >= 75) {
    return {
      label: 'Looks safe',
      tone: 'safe' as VerdictTone,
      icon: ShieldCheck,
      headline: 'This website looks safe.',
      action: 'You can continue, but only share personal details if you expected to visit this website.',
      short: 'No major warning signs were found.',
    }
  }
  if (score >= 45) {
    return {
      label: 'Be careful',
      tone: 'caution' as VerdictTone,
      icon: ShieldQuestion,
      headline: 'Be careful with this website.',
      action: 'Do not type passwords, bank details, or codes until you are sure this is the real website.',
      short: 'Some things look normal, but warning signs were found.',
    }
  }
  return {
    label: 'Do not use',
    tone: 'danger' as VerdictTone,
    icon: ShieldX,
    headline: 'This website looks risky.',
    action: 'Close the page. Do not sign in, pay, download anything, or share personal information.',
    short: 'This link has warning signs often seen in scam websites.',
  }
}

function toneClasses(tone: VerdictTone) {
  if (tone === 'safe') {
    return {
      panel: 'border-emerald-300 bg-gradient-to-br from-emerald-50 to-white text-emerald-950',
      badge: 'bg-emerald-700 text-white',
      score: '#059669',
      soft: 'bg-emerald-50 text-emerald-900 border-emerald-200',
    }
  }
  if (tone === 'caution') {
    return {
      panel: 'border-amber-300 bg-gradient-to-br from-amber-50 to-white text-amber-950',
      badge: 'bg-amber-700 text-white',
      score: '#d97706',
      soft: 'bg-amber-50 text-amber-950 border-amber-200',
    }
  }
  return {
    panel: 'border-rose-300 bg-gradient-to-br from-rose-50 to-white text-rose-950',
    badge: 'bg-rose-700 text-white',
    score: '#e11d48',
    soft: 'bg-rose-50 text-rose-950 border-rose-200',
  }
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
    return 'Unknown website'
  }
}

function valueOf(result: AnalyzeResponse, key: string) {
  const value = result.inspection[key]
  if (value === true) return 'Yes'
  if (value === false) return 'No'
  if (value === null || value === undefined || value === '') return 'Not found'
  return String(value)
}

function yesNo(value: unknown) {
  if (value === true) return 'Yes'
  if (value === false) return 'No'
  if (value === null || value === undefined || value === '') return 'Not found'
  return String(value)
}

function domainInfo(result: AnalyzeResponse): DomainIntelligence {
  const value = result.inspection.domain_intelligence
  return value && typeof value === 'object' ? value as DomainIntelligence : {}
}

function explainFinding(item: ScoreEvidence | string) {
  const label = typeof item === 'string' ? item : item.label
  const lower = label.toLowerCase()
  if (lower.includes('https')) return 'The website is not using the safer HTTPS connection.'
  if (lower.includes('keyword')) return 'The link uses urgent words often found in scam messages.'
  if (lower.includes('inspect') || lower.includes('reached') || lower.includes('reachable')) return 'The scanner could not fully open the website.'
  if (lower.includes('dns')) return 'The website address does not point to a normal public website right now.'
  if (lower.includes('brand')) return 'The address may be trying to look like a known company.'
  if (lower.includes('form')) return 'The page may ask for sensitive information.'
  return label
}

function simpleReasons(result: AnalyzeResponse) {
  const evidence = result.score_breakdown.evidence ?? []
  const warnings = result.warnings.slice(0, 2)
  const combined = [...evidence.map(explainFinding), ...warnings.map(explainFinding)]
  return Array.from(new Set(combined)).slice(0, 3)
}

function nextSteps(result: AnalyzeResponse) {
  if (result.trust_score >= 75) return ['Check the address at the top of your browser.', 'Only continue if this is the website you meant to visit.', 'Be careful with unexpected downloads.']
  if (result.trust_score >= 45) return ['Do not enter passwords or payment details yet.', 'Open the real company website yourself instead.', 'Ask the sender if they really sent this link.']
  return ['Close the website.', 'Do not share passwords, card details, or codes.', 'Report or delete the message that sent you here.']
}

function confidenceLabel(result: AnalyzeResponse) {
  if (result.confidence === 'High') return 'Strong answer'
  if (result.confidence === 'Medium') return 'Good first check'
  return 'Limited signal'
}

export default function App() {
  const [url, setUrl] = useState(examples[0].url)
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const targetDomain = useMemo(() => domainFromUrl(normalizeUrl(url)), [url])

  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setResult(null)

    const normalizedUrl = normalizeUrl(url)
    if (!normalizedUrl) {
      setError('Please enter a website link.')
      return
    }

    setUrl(normalizedUrl)
    setLoading(true)
    try {
      setResult(await analyzeUrl(normalizedUrl))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The scanner is not responding right now.')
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
              <div className="text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-500">Simple Website Safety Check</div>
            </div>
          </div>
          <div className="hidden items-center gap-2 rounded-full border border-slate-200 bg-white/85 px-4 py-2 text-sm font-medium text-slate-700 shadow-sm sm:flex">
            <span className="h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_0_4px_rgba(16,185,129,0.15)]" />
            <Clock size={16} /> Scanner online
          </div>
        </header>

        <section className="grid min-h-0 flex-1 place-items-center py-6">
          <div className="w-full max-w-2xl">
            <div className="mb-6 text-center">
              <p className="mb-3 text-xs font-semibold uppercase tracking-[0.22em] text-teal-700">For everyday users</p>
              <h1 className="text-balance text-5xl font-semibold leading-[0.95] tracking-tight text-slate-950">
                Is this website safe?
              </h1>
              <p className="mx-auto mt-4 max-w-xl text-lg leading-8 text-slate-600">
                Paste a website link. We give you a simple score and plain advice.
              </p>
            </div>

            <form onSubmit={submit} className="rounded-[1.5rem] border border-slate-200 bg-white/95 p-5 shadow-2xl shadow-slate-300/70 backdrop-blur" aria-busy={loading}>
              <label className="mb-2 block text-sm font-semibold text-slate-700">Website link</label>
              <div className="flex flex-col gap-3 sm:flex-row">
                <label className="relative min-w-0 flex-1">
                  <span className="sr-only">Website link</span>
                  <Link2 className="absolute left-4 top-1/2 -translate-y-1/2 text-slate-400" size={20} />
                  <input
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                    aria-describedby="target-domain"
                    className="h-16 w-full rounded-2xl border border-slate-200 bg-slate-50 pl-12 pr-4 text-lg font-medium outline-none transition placeholder:text-slate-400 focus:border-slate-950 focus:bg-white focus:ring-4 focus:ring-slate-200"
                    placeholder="example.com"
                    inputMode="url"
                    autoComplete="url"
                  />
                </label>
                <button
                  type="submit"
                  disabled={loading}
                  aria-label={loading ? 'Checking website' : 'Check website'}
                  className="inline-flex h-16 shrink-0 items-center justify-center gap-2 rounded-2xl bg-slate-950 px-7 text-base font-semibold text-white shadow-lg shadow-slate-300 transition hover:-translate-y-0.5 hover:bg-slate-800 focus:outline-none focus:ring-4 focus:ring-slate-300 disabled:translate-y-0 disabled:cursor-wait disabled:opacity-70 sm:w-auto"
                >
                  {loading ? <Loader2 className="animate-spin" size={20} /> : <Search size={20} />}
                  {loading ? 'Checking' : 'Check'}
                </button>
              </div>
              <div id="target-domain" className="mt-3 flex flex-wrap items-center justify-between gap-2 text-sm font-medium text-slate-500">
                <span className="truncate">Checking: <span className="font-semibold text-slate-700">{targetDomain}</span></span>
                <span className="shrink-0 rounded-full bg-teal-50 px-3 py-1.5 text-teal-700">No sign-in needed</span>
              </div>
              <div className="mt-4 grid gap-2 sm:grid-cols-3">
                {examples.map((example) => (
                  <button
                    key={example.url}
                    type="button"
                    onClick={() => {
                      setUrl(example.url)
                      setError('')
                    }}
                    aria-pressed={url === example.url}
                    className={`min-w-0 rounded-xl border px-2 py-2 text-left transition hover:-translate-y-0.5 hover:border-slate-300 hover:bg-white hover:shadow-sm ${
                      normalizeUrl(url) === example.url ? 'border-slate-950 bg-white shadow-sm ring-2 ring-slate-200' : 'border-slate-200 bg-slate-50'
                    }`}
                  >
                    <span className="block text-[10px] font-bold uppercase tracking-[0.13em] text-slate-500">{example.label}</span>
                    <span className="mt-1 block truncate text-xs font-medium text-slate-700">{example.url}</span>
                  </button>
                ))}
              </div>
            </form>

            {error && (
              <div className="mt-4 flex items-start gap-2 rounded-xl border border-rose-200 bg-rose-50 p-3 text-sm font-medium text-rose-800" role="alert">
                <TriangleAlert size={17} className="mt-0.5 shrink-0" />
                {error}
              </div>
            )}

            <div className="mt-5 grid grid-cols-2 gap-2 sm:grid-cols-4" aria-label="Checks included">
              {checks.map((check) => (
                <div key={check} className="flex min-h-11 items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white/80 px-3 py-2 text-center text-sm font-medium leading-5 text-slate-700 shadow-sm">
                  <CheckCircle2 size={16} className="shrink-0 text-teal-700" />
                  {check}
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>

      {result && <ResultModal result={result} onClose={() => setResult(null)} />}
    </main>
  )
}

function ResultModal({ result, onClose }: { result: AnalyzeResponse; onClose: () => void }) {
  useEffect(() => {
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === 'Escape') onClose()
    }

    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [onClose])

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-center bg-slate-950/45 p-5 backdrop-blur-sm"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div
        className="relative flex max-h-[calc(100vh-2rem)] w-full max-w-5xl flex-col overflow-hidden rounded-[1.5rem] border border-slate-200 bg-white p-4 shadow-2xl shadow-slate-950/30 lg:h-[min(720px,calc(100vh-2rem))]"
        role="dialog"
        aria-modal="true"
        aria-labelledby="result-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <button
          type="button"
          onClick={onClose}
          className="absolute right-4 top-4 z-10 grid h-10 w-10 place-items-center rounded-full border border-slate-200 bg-white text-slate-600 shadow-sm transition hover:bg-slate-50 hover:text-slate-950"
          aria-label="Close result"
        >
          <X size={20} />
        </button>
        <SimpleResult result={result} />
      </div>
    </div>
  )
}

function SimpleResult({ result }: { result: AnalyzeResponse }) {
  const currentVerdict = verdict(result.trust_score)
  const classes = toneClasses(currentVerdict.tone)
  const VerdictIcon = currentVerdict.icon
  const reasons = simpleReasons(result)
  const domain = domainInfo(result)
  const inspectedDomain = domainFromUrl(result.final_url || result.url)

  return (
    <div className="grid h-full min-h-0 gap-4 overflow-auto pr-1 lg:grid-cols-[1fr_0.92fr] lg:overflow-hidden lg:pr-0" aria-live="polite">
      <section className={`flex min-h-0 flex-col justify-between rounded-[1.25rem] border p-4 shadow-xl ${classes.panel}`}>
        <div>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className={`inline-flex items-center gap-2 rounded-full px-4 py-2 text-base font-semibold ${classes.badge}`}>
              <VerdictIcon size={20} /> {currentVerdict.label}
            </span>
            <span className="max-w-[52%] truncate rounded-full bg-white/85 px-3 py-1.5 text-sm font-semibold text-slate-700 ring-1 ring-slate-200/70">
              {inspectedDomain}
            </span>
          </div>

          <div className="mt-4 flex flex-col items-center gap-5 text-center sm:flex-row sm:text-left">
            <div
              className="score-ring grid h-36 w-36 shrink-0 place-items-center rounded-full p-2 shadow-lg shadow-black/5"
              style={{ '--score-value': result.trust_score, '--score-color': classes.score } as CSSProperties}
            >
              <div className="grid h-full w-full place-items-center rounded-full bg-white shadow-inner">
                <div className="text-center">
                  <div className="text-5xl font-semibold tracking-tight">{result.trust_score}</div>
                  <div className="text-xs font-bold uppercase tracking-[0.16em] text-slate-500">out of 100</div>
                </div>
              </div>
            </div>
            <div>
              <div id="result-title" className="mb-2 text-sm font-bold uppercase tracking-[0.14em] text-slate-500">{confidenceLabel(result)}</div>
              <h2 className="text-balance text-3xl font-semibold leading-tight">{currentVerdict.headline}</h2>
              <p className="mt-2 text-base leading-7">{currentVerdict.short}</p>
            </div>
          </div>
        </div>

        <div className={`mt-4 rounded-[1rem] border p-4 ${classes.soft}`}>
          <div className="text-sm font-bold uppercase tracking-[0.14em]">What to do</div>
          <p className="mt-2 text-base font-semibold leading-7">{currentVerdict.action}</p>
        </div>

        <AdvancedDetails result={result} domain={domain} compact />
      </section>

      <section className="grid min-h-0 gap-3 lg:grid-rows-[1fr_auto]">
        <div className="rounded-[1.1rem] border border-slate-200 bg-white p-4 shadow-sm">
          <h2 className="text-xl font-semibold">Why we say this</h2>
          <div className="mt-3 grid gap-2">
            {(reasons.length ? reasons.slice(0, 3) : ['No major warning signs were found.']).map((reason) => (
              <div key={reason} className="flex items-start gap-3 rounded-xl bg-slate-50 p-3 text-base leading-6 text-slate-800">
                <CheckCircle2 size={19} className="mt-0.5 shrink-0 text-teal-700" />
                <span>{reason}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-[1.1rem] border border-slate-200 bg-slate-50 p-4 shadow-sm">
          <h2 className="text-xl font-semibold">Your next steps</h2>
          <ol className="mt-3 grid gap-2">
            {nextSteps(result).map((step, index) => (
              <li key={step} className="flex items-center gap-3 rounded-xl bg-white p-3 text-base text-slate-800 shadow-sm">
                <span className="grid h-7 w-7 shrink-0 place-items-center rounded-full bg-slate-950 text-sm font-bold text-white">{index + 1}</span>
                <span>{step}</span>
              </li>
            ))}
          </ol>
        </div>
      </section>
    </div>
  )
}

function AdvancedDetails({ result, domain, compact = false }: { result: AnalyzeResponse; domain: DomainIntelligence; compact?: boolean }) {
  return (
    <details className={`group mt-3 rounded-[1.1rem] border border-slate-200 bg-white shadow-sm ${compact ? 'p-3' : 'p-4'}`}>
      <summary className="flex cursor-pointer list-none items-center justify-between gap-3 text-base font-semibold text-slate-950">
        Advanced details
        <ChevronDown className="transition group-open:rotate-180" size={20} />
      </summary>
      <div className="mt-3 grid gap-2 text-sm md:grid-cols-2">
        <AdvancedFact icon={<LockKeyhole size={16} />} label="Secure connection" value={friendlyTls(valueOf(result, 'tls_valid'))} />
        <AdvancedFact icon={<Globe size={16} />} label="Website loads" value={valueOf(result, 'reachable')} />
        <AdvancedFact icon={<ExternalLink size={16} />} label="Redirects" value={valueOf(result, 'redirect_count')} />
        <AdvancedFact icon={<Globe size={16} />} label="Domain" value={domain.registrable_domain || 'Not found'} />
        <AdvancedFact icon={<Globe size={16} />} label="DNS works" value={yesNo(domain.dns_resolves)} />
        <AdvancedFact icon={<Globe size={16} />} label="Email protection" value={`SPF: ${yesNo(domain.has_spf)} / DMARC: ${yesNo(domain.has_dmarc)}`} />
      </div>
    </details>
  )
}

function AdvancedFact({ icon, label, value }: { icon: ReactNode; label: string; value: string }) {
  return (
    <div className="rounded-xl bg-slate-50 p-3">
      <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-[0.12em] text-slate-500">
        {icon}
        {label}
      </div>
      <div className="mt-1 break-words text-base font-semibold text-slate-900">{value}</div>
    </div>
  )
}

function friendlyTls(value: string) {
  if (value === 'Yes') return 'Valid'
  if (value === 'No') return 'Invalid'
  return value
}
