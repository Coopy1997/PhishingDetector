import { useEffect, useMemo, useState } from 'react'
import type { CSSProperties, FormEvent, ReactNode } from 'react'
import {
  CheckCircle2,
  ChevronDown,
  Clock,
  Copy,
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

const checks = ['Website address', 'Secure connection', 'Can the site load?', 'Warning words', 'Hidden redirects', 'Forms', 'Domain records', 'Brand lookalikes']
const trustPills = ['No account', '60-signal model', 'Live check']
const scanHighlights = ['Checking the link', 'Testing website safety', 'Reviewing domain records', 'Looking for brand tricks']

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
  if (lower.includes('file')) return 'The link points to a file type that scammers often use.'
  if (lower.includes('encoded') || lower.includes('another url') || lower.includes('hidden')) return 'The link may be hiding or passing you to another website.'
  if (lower.includes('free hosting')) return 'The site uses free hosting with account-warning language.'
  if (lower.includes('unusual port')) return 'The link uses an unusual technical connection.'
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

function riskBand(result: AnalyzeResponse) {
  if (result.trust_score >= 75) return 'Low risk'
  if (result.trust_score >= 45) return 'Mixed signals'
  return 'High risk'
}

function checkedTime(result: AnalyzeResponse) {
  try {
    return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(result.scanned_at))
  } catch {
    return 'Just now'
  }
}

function reportText(result: AnalyzeResponse) {
  const currentVerdict = verdict(result.trust_score)
  const reasons = simpleReasons(result)
  return [
    `LinkScope result for ${domainFromUrl(result.final_url || result.url)}`,
    `Trust score: ${result.trust_score}/100 (${currentVerdict.label})`,
    `Advice: ${currentVerdict.action}`,
    reasons.length ? `Why: ${reasons.join(' ')}` : '',
    `Checked: ${checkedTime(result)}`,
  ].filter(Boolean).join('\n')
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
    <main className="premium-shell app-shell overflow-x-hidden text-slate-950">
      <div className="mx-auto flex min-h-[100dvh] w-full max-w-7xl flex-col px-4 py-3 sm:px-5 sm:py-4 lg:px-8">
        <header className="flex shrink-0 items-center justify-between gap-4 border-b border-slate-200/80 pb-3">
          <div className="flex items-center gap-3">
            <span className="grid h-11 w-11 place-items-center rounded-2xl bg-slate-950 text-white shadow-lg shadow-slate-300 sm:h-10 sm:w-10 sm:rounded-xl">
              <Fingerprint size={23} />
            </span>
            <div>
              <div className="text-xl font-semibold leading-tight sm:text-lg">LinkScope</div>
              <div className="hidden text-[11px] font-semibold uppercase tracking-[0.18em] text-slate-500 sm:block">Simple Website Safety Check</div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <div className="hidden items-center gap-2 rounded-full border border-slate-200 bg-white/85 px-4 py-2 text-sm font-medium text-slate-700 shadow-sm sm:flex">
              <span className="h-2 w-2 rounded-full bg-emerald-500 shadow-[0_0_0_4px_rgba(16,185,129,0.15)]" />
              <Clock size={16} /> Scanner online
            </div>
            <div className="rounded-full border border-slate-200 bg-white/85 px-3 py-2 text-sm font-semibold text-slate-700 shadow-sm sm:hidden">
              Online
            </div>
          </div>
        </header>

        <section className="grid flex-1 place-items-center py-4 sm:py-6 lg:py-8">
          <div className="w-full max-w-3xl">
            <div className="mb-5 text-center sm:mb-6 lg:mb-7">
              <div className="mb-3 flex justify-center">
                <span className="rounded-full border border-teal-100 bg-teal-50 px-3 py-1.5 text-xs font-semibold uppercase tracking-[0.18em] text-teal-700 shadow-sm">
                  For everyday users
                </span>
              </div>
              <h1 className="text-balance text-4xl font-semibold leading-[0.96] tracking-tight text-slate-950 sm:text-5xl lg:text-6xl">
                Is this website safe?
              </h1>
              <p className="mx-auto mt-3 max-w-xl text-base leading-7 text-slate-600 sm:mt-4 sm:text-lg sm:leading-8">
                Paste a website link. We give you a simple score, plain advice, and a quick safety report.
              </p>
              <div className="mx-auto mt-4 flex max-w-md flex-wrap justify-center gap-2">
                {trustPills.map((pill) => (
                  <span key={pill} className="rounded-full border border-slate-200 bg-white/85 px-3 py-1.5 text-xs font-semibold text-slate-600 shadow-sm">
                    {pill}
                  </span>
                ))}
              </div>
            </div>

            <form onSubmit={submit} className="rounded-[1.65rem] border border-slate-200 bg-white/95 p-4 shadow-2xl shadow-slate-300/70 backdrop-blur sm:p-5 lg:p-6" aria-busy={loading}>
              <div className="mb-2 flex items-center justify-between gap-3">
                <label className="block text-sm font-semibold text-slate-700">Website link</label>
                <span className="hidden text-xs font-semibold text-slate-400 sm:block">Paste or type any URL</span>
              </div>
              <div className="flex flex-col gap-3 sm:flex-row">
                <label className="relative min-w-0 flex-1">
                  <span className="sr-only">Website link</span>
                  <Link2 className="absolute left-4 top-1/2 -translate-y-1/2 text-slate-400" size={20} />
                  <input
                    value={url}
                    onChange={(event) => setUrl(event.target.value)}
                    aria-describedby="target-domain"
                    className="h-16 w-full rounded-2xl border border-slate-200 bg-slate-50 pl-12 pr-4 text-base font-medium outline-none transition placeholder:text-slate-400 focus:border-slate-950 focus:bg-white focus:ring-4 focus:ring-slate-200 sm:text-lg"
                    placeholder="example.com"
                    inputMode="url"
                    autoComplete="url"
                  />
                </label>
                <button
                  type="submit"
                  disabled={loading}
                  aria-label={loading ? 'Checking website' : 'Check website'}
                  className="inline-flex h-16 shrink-0 items-center justify-center gap-2 rounded-2xl bg-slate-950 px-7 text-base font-semibold text-white shadow-lg shadow-slate-300 transition hover:-translate-y-0.5 hover:bg-slate-800 focus:outline-none focus:ring-4 focus:ring-slate-300 disabled:translate-y-0 disabled:cursor-wait disabled:opacity-70 sm:w-auto lg:px-9"
                >
                  {loading ? <Loader2 className="animate-spin" size={20} /> : <Search size={20} />}
                  {loading ? 'Checking' : 'Check'}
                </button>
              </div>
              <div id="target-domain" className="mt-3 flex flex-wrap items-center justify-between gap-2 text-sm font-medium text-slate-500">
                <span className="truncate">Checking: <span className="font-semibold text-slate-700">{targetDomain}</span></span>
                <span className="shrink-0 rounded-full bg-teal-50 px-3 py-1.5 text-teal-700">No sign-in needed</span>
              </div>
              <div className="mt-4 grid grid-cols-3 gap-2">
                {examples.map((example) => (
                  <button
                    key={example.url}
                    type="button"
                    onClick={() => {
                      setUrl(example.url)
                      setError('')
                    }}
                    aria-pressed={normalizeUrl(url) === example.url}
                    className={`min-w-0 rounded-xl border px-2 py-2 text-center transition hover:-translate-y-0.5 hover:border-slate-300 hover:bg-white hover:shadow-sm sm:px-3 sm:py-2.5 sm:text-left ${
                      normalizeUrl(url) === example.url ? 'border-slate-950 bg-white shadow-sm ring-2 ring-slate-200' : 'border-slate-200 bg-slate-50'
                    }`}
                  >
                    <span className="block text-[9px] font-bold uppercase tracking-[0.11em] text-slate-500 sm:text-[10px] sm:tracking-[0.13em]">{example.label}</span>
                    <span className="mt-1 hidden truncate text-xs font-medium text-slate-700 sm:block">{example.url}</span>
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

            {loading && <LoadingStatus />}

            <div className="mt-4 grid grid-cols-2 gap-2 sm:mt-5 sm:grid-cols-4" aria-label="Checks included">
              {checks.map((check) => (
                <div key={check} className="flex min-h-11 items-center justify-center gap-2 rounded-xl border border-slate-200 bg-white/80 px-2.5 py-2 text-center text-xs font-medium leading-5 text-slate-700 shadow-sm sm:px-3 sm:text-sm">
                  <CheckCircle2 size={16} className="shrink-0 text-teal-700" />
                  {check}
                </div>
              ))}
            </div>
          </div>
        </section>
        <footer className="shrink-0 pt-3 text-center text-xs text-slate-600">
          Made by{' '}
          <a href="https://slimedigital.tech/" target="_blank" rel="noopener" className="underline underline-offset-2 hover:text-slate-950">Slime Digital</a>
        </footer>
      </div>

      {result && <ResultModal result={result} onClose={() => setResult(null)} />}
    </main>
  )
}

function LoadingStatus() {
  return (
    <div className="mt-4 rounded-2xl border border-slate-200 bg-white/90 p-3 shadow-lg shadow-slate-200/70" role="status" aria-live="polite">
      <div className="flex items-center gap-3">
        <span className="grid h-10 w-10 shrink-0 place-items-center rounded-2xl bg-slate-950 text-white">
          <Loader2 className="animate-spin" size={19} />
        </span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-slate-950">Running the safety check</div>
          <div className="mt-1 grid grid-cols-2 gap-1.5 sm:grid-cols-4">
            {scanHighlights.map((item) => (
              <span key={item} className="truncate rounded-full bg-slate-50 px-2.5 py-1 text-xs font-semibold text-slate-600 ring-1 ring-slate-200">
                {item}
              </span>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}

function ResultModal({ result, onClose }: { result: AnalyzeResponse; onClose: () => void }) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    function closeOnEscape(event: KeyboardEvent) {
      if (event.key === 'Escape') onClose()
    }

    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [onClose])

  async function copyReport() {
    try {
      await navigator.clipboard.writeText(reportText(result))
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      setCopied(false)
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-end bg-slate-950/45 p-3 backdrop-blur-sm sm:place-items-center sm:p-5"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose()
      }}
    >
      <div
        className="result-dialog relative flex max-h-[calc(100dvh-1.5rem)] w-full max-w-5xl flex-col overflow-hidden rounded-[1.35rem] border border-slate-200 bg-white p-3 shadow-2xl shadow-slate-950/30 sm:rounded-[1.5rem] sm:p-4 lg:h-[min(720px,calc(100vh-2rem))]"
        role="dialog"
        aria-modal="true"
        aria-labelledby="result-title"
        onMouseDown={(event) => event.stopPropagation()}
      >
        <button
          type="button"
          onClick={copyReport}
          className="absolute right-16 top-3 z-10 inline-flex h-11 items-center justify-center gap-2 rounded-full border border-slate-200 bg-white px-4 text-sm font-semibold text-slate-700 shadow-sm transition hover:bg-slate-50 hover:text-slate-950 sm:right-16 sm:top-4 sm:h-10"
          aria-label="Copy report"
        >
          <Copy size={17} />
          <span className="hidden sm:inline">{copied ? 'Copied' : 'Copy'}</span>
        </button>
        <button
          type="button"
          onClick={onClose}
          className="absolute right-3 top-3 z-10 grid h-11 w-11 place-items-center rounded-full border border-slate-200 bg-white text-slate-600 shadow-sm transition hover:bg-slate-50 hover:text-slate-950 sm:right-4 sm:top-4 sm:h-10 sm:w-10"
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
  const reasonIcon = currentVerdict.tone === 'safe' ? CheckCircle2 : TriangleAlert

  return (
    <div className="grid h-full min-h-0 gap-3 overflow-auto pr-1 sm:gap-4 lg:grid-cols-[1fr_0.92fr] lg:overflow-hidden lg:pr-0" aria-live="polite">
      <section className={`flex min-h-0 flex-col rounded-[1.15rem] border p-4 shadow-xl sm:rounded-[1.25rem] lg:p-5 ${classes.panel}`}>
        <div className="shrink-0">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className={`inline-flex items-center gap-2 rounded-full px-4 py-2 text-sm font-semibold sm:text-base ${classes.badge}`}>
              <VerdictIcon size={20} /> {currentVerdict.label}
            </span>
            <span className="max-w-full truncate rounded-full bg-white/85 px-3 py-1.5 pr-10 text-sm font-semibold text-slate-700 ring-1 ring-slate-200/70 sm:max-w-[52%] sm:pr-3">
              {inspectedDomain}
            </span>
          </div>

          <div className="mt-4 flex flex-col items-center gap-4 text-center sm:flex-row sm:items-start sm:gap-5 sm:text-left">
            <div
              className="score-ring grid h-32 w-32 shrink-0 place-items-center rounded-full p-2 shadow-lg shadow-black/5 sm:h-36 sm:w-36 lg:h-40 lg:w-40"
              style={{ '--score-value': result.trust_score, '--score-color': classes.score } as CSSProperties}
            >
              <div className="grid h-full w-full place-items-center rounded-full bg-white shadow-inner">
                <div className="text-center">
                  <div className="text-5xl font-semibold tracking-tight lg:text-6xl">{result.trust_score}</div>
                  <div className="text-[11px] font-bold uppercase tracking-[0.16em] text-slate-500 sm:text-xs">out of 100</div>
                </div>
              </div>
            </div>
            <div>
              <div id="result-title" className="mb-2 text-xs font-bold uppercase tracking-[0.14em] text-slate-500 sm:text-sm">{confidenceLabel(result)}</div>
              <h2 className="text-balance text-2xl font-semibold leading-tight sm:text-3xl lg:text-[2.15rem]">{currentVerdict.headline}</h2>
              <p className="mt-2 text-sm leading-6 sm:text-base sm:leading-7">{currentVerdict.short}</p>
              <div className="mt-3 flex flex-wrap justify-center gap-2 sm:justify-start">
                <span className="rounded-full bg-white/85 px-3 py-1.5 text-xs font-bold uppercase tracking-[0.12em] text-slate-600 ring-1 ring-slate-200/70">
                  {riskBand(result)}
                </span>
                <span className="rounded-full bg-white/85 px-3 py-1.5 text-xs font-semibold text-slate-600 ring-1 ring-slate-200/70">
                  Checked {checkedTime(result)}
                </span>
              </div>
            </div>
          </div>
        </div>

        <div className={`mt-4 shrink-0 rounded-[1rem] border p-3 sm:p-4 lg:mt-5 ${classes.soft}`}>
          <div className="text-xs font-bold uppercase tracking-[0.14em] sm:text-sm">What to do</div>
          <p className="mt-2 text-sm font-semibold leading-6 sm:text-base sm:leading-7">{currentVerdict.action}</p>
        </div>

        <ScoreMeter result={result} />

        <div className="mt-auto shrink-0 pt-3">
          <AdvancedDetails result={result} domain={domain} compact />
        </div>
      </section>

      <section className="grid min-h-0 gap-3 lg:grid-rows-[1fr_auto]">
        <div className="rounded-[1.1rem] border border-slate-200 bg-white p-3 shadow-sm sm:p-4">
          <h2 className="text-lg font-semibold sm:text-xl">Why we say this</h2>
          <div className="mt-3 grid gap-2">
            {(reasons.length ? reasons.slice(0, 3) : ['No major warning signs were found.']).map((reason) => (
              <div key={reason} className="flex items-start gap-3 rounded-xl bg-slate-50 p-3 text-sm leading-6 text-slate-800 sm:text-base">
                {reasonIcon === CheckCircle2 ? (
                  <CheckCircle2 size={19} className="mt-0.5 shrink-0 text-teal-700" />
                ) : (
                  <TriangleAlert size={19} className="mt-0.5 shrink-0 text-amber-700" />
                )}
                <span>{reason}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-[1.1rem] border border-slate-200 bg-slate-50 p-3 shadow-sm sm:p-4">
          <h2 className="text-lg font-semibold sm:text-xl">Your next steps</h2>
          <ol className="mt-3 grid gap-2">
            {nextSteps(result).map((step, index) => (
              <li key={step} className="flex min-h-12 items-center gap-3 rounded-xl bg-white p-3 text-sm leading-6 text-slate-800 shadow-sm sm:text-base">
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

function ScoreMeter({ result }: { result: AnalyzeResponse }) {
  const currentVerdict = verdict(result.trust_score)
  const classes = toneClasses(currentVerdict.tone)

  return (
    <div className="mt-3 shrink-0 rounded-[1rem] border border-white/70 bg-white/80 p-3 shadow-sm">
      <div className="flex items-center justify-between gap-3 text-xs font-bold uppercase tracking-[0.12em] text-slate-500">
        <span>Safety meter</span>
        <span>{result.trust_score}/100</span>
      </div>
      <div className="mt-2 h-3 overflow-hidden rounded-full bg-slate-200">
        <div
          className="h-full rounded-full transition-all"
          style={{ width: `${result.trust_score}%`, backgroundColor: classes.score }}
        />
      </div>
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
        <AdvancedFact icon={<Fingerprint size={16} />} label="Model" value={result.model_source} />
        <AdvancedFact icon={<Clock size={16} />} label="Checked" value={checkedTime(result)} />
        <AdvancedFact icon={<Fingerprint size={16} />} label="Scan ID" value={result.scan_id.slice(0, 8)} />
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
