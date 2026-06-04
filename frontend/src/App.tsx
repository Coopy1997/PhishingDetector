import { useMemo, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronRight,
  Clock,
  ExternalLink,
  Fingerprint,
  Globe,
  Link2,
  Loader2,
  LockKeyhole,
  Radar,
  Search,
  ShieldCheck,
  ShieldX,
} from 'lucide-react'
import { analyzeUrl } from './services/api'
import type { AnalyzeResponse, DomainIntelligence } from './types'

const examples = [
  'https://www.google.com',
  'https://www.microsoft.com',
  'http://login-verify-account-security.example.com/update?session=12345',
]

const checks = [
  'URL risk signals',
  'Redirect chain',
  'TLS certificate',
  'Security headers',
  'Login forms',
  'External form actions',
  'Brand impersonation',
  'Domain age',
  'DMARC / SPF',
  'Suspicious keywords',
  'Page structure',
]

function verdict(score: number) {
  if (score >= 75) return { label: 'Trusted', tone: 'emerald', icon: ShieldCheck }
  if (score >= 45) return { label: 'Use Caution', tone: 'amber', icon: AlertTriangle }
  return { label: 'High Risk', tone: 'rose', icon: ShieldX }
}

function toneClasses(tone: string) {
  if (tone === 'emerald') return 'border-emerald-400/30 bg-emerald-400/10 text-emerald-100'
  if (tone === 'amber') return 'border-amber-400/30 bg-amber-400/10 text-amber-100'
  return 'border-rose-400/30 bg-rose-400/10 text-rose-100'
}

function valueOf(result: AnalyzeResponse, key: string) {
  const value = result.inspection[key]
  if (value === true) return 'Yes'
  if (value === false) return 'No'
  if (value === null || value === undefined || value === '') return 'Not found'
  return String(value)
}

function stringList(result: AnalyzeResponse, key: string) {
  const value = result.inspection[key]
  return Array.isArray(value) ? value.map(String) : []
}

function domainInfo(result: AnalyzeResponse): DomainIntelligence {
  const value = result.inspection.domain_intelligence
  return value && typeof value === 'object' ? value as DomainIntelligence : {}
}

function yesNo(value: unknown) {
  if (value === true) return 'Yes'
  if (value === false) return 'No'
  if (value === null || value === undefined || value === '') return 'Not found'
  return String(value)
}

export default function App() {
  const [url, setUrl] = useState(examples[0])
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const currentVerdict = useMemo(() => verdict(result?.trust_score ?? 0), [result])
  const VerdictIcon = currentVerdict.icon

  async function submit(event: FormEvent) {
    event.preventDefault()
    setError('')
    setResult(null)

    if (!url.trim()) {
      setError('Enter a link to check.')
      return
    }

    setLoading(true)
    try {
      setResult(await analyzeUrl(url.trim()))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'The scan service is not responding.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="min-h-screen bg-[#f4f7fb] text-slate-950">
      <section className="border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-5">
          <div className="flex items-center gap-3">
            <span className="grid h-11 w-11 place-items-center rounded-lg bg-slate-950 text-white">
              <Fingerprint size={23} />
            </span>
            <div>
              <div className="text-lg font-semibold tracking-tight">LinkScope</div>
              <div className="text-xs font-medium uppercase tracking-[0.18em] text-slate-500">Phishing Checker</div>
            </div>
          </div>
          <div className="hidden items-center gap-2 rounded-full border border-slate-200 px-4 py-2 text-sm text-slate-600 sm:flex">
            <Clock size={16} /> Live trust scoring
          </div>
        </div>
      </section>

      <section className="mx-auto grid max-w-7xl gap-8 px-5 py-10 lg:grid-cols-[0.95fr_1.05fr] lg:py-14">
        <div className="space-y-7">
          <div>
            <p className="mb-4 text-sm font-semibold uppercase tracking-[0.2em] text-slate-500">Full service link investigation</p>
            <h1 className="max-w-3xl text-5xl font-semibold tracking-tight text-slate-950 sm:text-6xl">
              Check a suspicious link before you trust it.
            </h1>
            <p className="mt-5 max-w-2xl text-lg leading-8 text-slate-600">
              Paste a URL and get a trust score, technical evidence, and a plain-language explanation based on URL intelligence and live website inspection.
            </p>
          </div>

          <form onSubmit={submit} className="rounded-xl border border-slate-200 bg-white p-3 shadow-sm">
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Link2 className="absolute left-4 top-1/2 -translate-y-1/2 text-slate-400" size={20} />
                <input
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  className="h-14 w-full rounded-lg border border-slate-200 bg-slate-50 pl-12 pr-4 text-base outline-none transition focus:border-slate-950 focus:bg-white"
                  placeholder="https://example.com/login"
                />
              </div>
              <button
                type="submit"
                disabled={loading}
                className="inline-flex h-14 min-w-36 items-center justify-center gap-2 rounded-lg bg-slate-950 px-6 font-semibold text-white transition hover:bg-slate-800 disabled:cursor-wait disabled:opacity-70"
              >
                {loading ? <Loader2 className="animate-spin" size={19} /> : <Search size={19} />}
                Scan link
              </button>
            </div>
            <div className="mt-3 flex flex-wrap gap-2">
              {examples.map((example) => (
                <button
                  key={example}
                  type="button"
                  onClick={() => setUrl(example)}
                  className="rounded-md bg-slate-100 px-3 py-2 text-xs font-medium text-slate-600 transition hover:bg-slate-200"
                >
                  {example}
                </button>
              ))}
            </div>
          </form>

          {error && (
            <div className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm font-medium text-rose-700">
              {error}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            {checks.map((check) => (
              <div key={check} className="flex items-center gap-3 rounded-lg border border-slate-200 bg-white p-4 text-sm font-medium text-slate-700">
                <CheckCircle2 size={18} className="text-emerald-600" />
                {check}
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-6 shadow-xl shadow-slate-200/70">
          {!result && !loading && (
            <div className="flex min-h-[560px] flex-col justify-between">
              <div className="rounded-xl bg-slate-950 p-6 text-white">
                <Radar className="mb-8 text-cyan-300" size={40} />
                <h2 className="text-3xl font-semibold">Trust report preview</h2>
                <p className="mt-3 text-slate-300">
                  The report shows a trust score, verdict, redirects, TLS status, security headers, forms, and suspicious URL patterns.
                </p>
              </div>
              <div className="space-y-3">
                {['Trust score', 'Risk evidence', 'Website inspection', 'Recommended action'].map((item) => (
                  <div key={item} className="flex items-center justify-between rounded-lg bg-slate-50 p-4">
                    <span className="font-medium text-slate-700">{item}</span>
                    <ChevronRight size={18} className="text-slate-400" />
                  </div>
                ))}
              </div>
            </div>
          )}

          {loading && (
            <div className="grid min-h-[560px] place-items-center text-center">
              <div>
                <Loader2 className="mx-auto animate-spin text-slate-950" size={44} />
                <h2 className="mt-5 text-2xl font-semibold">Inspecting link</h2>
                <p className="mt-2 text-slate-600">Checking URL signals, redirects, TLS, headers, forms, and page structure.</p>
              </div>
            </div>
          )}

          {result && (
            <div className="space-y-6">
              {result.inspection.cache_hit === true && (
                <div className="rounded-lg border border-cyan-200 bg-cyan-50 p-3 text-sm font-medium text-cyan-800">
                  Served from the recent scan cache.
                </div>
              )}
              <div className={`rounded-xl border p-5 ${toneClasses(currentVerdict.tone)}`}>
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <div className="flex items-center gap-2 text-sm font-semibold uppercase tracking-[0.16em]">
                      <VerdictIcon size={18} /> {currentVerdict.label}
                    </div>
                    <div className="mt-4 text-6xl font-semibold tracking-tight">{result.trust_score}</div>
                    <div className="mt-1 text-sm">Trust score out of 100</div>
                  </div>
                  <div className="rounded-lg bg-white/65 px-4 py-3 text-right text-slate-800">
                    <div className="text-sm text-slate-500">Risk score</div>
                    <div className="text-2xl font-semibold">{result.risk_score}</div>
                  </div>
                </div>
                <div className="mt-5 h-3 overflow-hidden rounded-full bg-white/60">
                  <div className="h-full rounded-full bg-current" style={{ width: `${result.trust_score}%` }} />
                </div>
                <p className="mt-4 text-base font-medium">{result.summary}</p>
              </div>

              <div className="grid gap-3 sm:grid-cols-3">
                <Metric icon={<LockKeyhole size={18} />} label="TLS valid" value={valueOf(result, 'tls_valid')} />
                <Metric icon={<Globe size={18} />} label="Reachable" value={valueOf(result, 'reachable')} />
                <Metric icon={<ExternalLink size={18} />} label="Redirects" value={valueOf(result, 'redirect_count')} />
              </div>

              <ScorePanel result={result} />

              <section>
                <h2 className="text-lg font-semibold">Why this score?</h2>
                <div className="mt-3 space-y-2">
                  {result.reasons.map((reason) => (
                    <div key={reason} className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">
                      {reason}
                    </div>
                  ))}
                </div>
              </section>

              <section className="grid gap-4 md:grid-cols-2">
                <Panel title="Warnings" empty="No major warnings from the live inspection." items={result.warnings} />
                <Panel title="Positive signals" empty="No positive signals were collected." items={result.positives} />
                <Panel title="Risk factors" empty="No named risk factors were triggered." items={stringList(result, 'risk_factors')} />
                <Panel title="Redirect chain" empty="No redirects were followed." items={stringList(result, 'redirect_chain')} />
              </section>

              <section className="rounded-xl border border-slate-200 bg-slate-50 p-4">
                <h2 className="font-semibold">Technical inspection</h2>
                <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
                  <Detail label="Final URL" value={result.final_url || 'No redirect target'} />
                  <Detail label="Status" value={valueOf(result, 'status_code')} />
                  <Detail label="Page title" value={valueOf(result, 'page_title')} />
                  <Detail label="Content type" value={valueOf(result, 'content_type')} />
                  <Detail label="Forms" value={valueOf(result, 'forms_count')} />
                  <Detail label="Password fields" value={valueOf(result, 'password_fields')} />
                  <Detail label="Credential fields" value={valueOf(result, 'credential_fields')} />
                  <Detail label="URL brand impersonation" value={valueOf(result, 'url_brand_impersonation')} />
                  <Detail label="Page brand mismatch" value={valueOf(result, 'brand_mismatch')} />
                  <Detail label="External form actions" value={valueOf(result, 'external_form_actions')} />
                  <Detail label="Missing headers" value={Array.isArray(result.inspection.missing_security_headers) ? result.inspection.missing_security_headers.join(', ') || 'None' : 'Not found'} />
                </dl>
              </section>

              <DomainPanel info={domainInfo(result)} />
            </div>
          )}
        </div>
      </section>
    </main>
  )
}

function ScorePanel({ result }: { result: AnalyzeResponse }) {
  const categories = Object.entries(result.score_breakdown.category_scores ?? {})
  const evidence = result.score_breakdown.evidence ?? []
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="font-semibold">Score breakdown</h2>
        <div className="text-sm text-slate-500">Scan {result.scan_id.slice(0, 8)} • {new Date(result.scanned_at).toLocaleString()}</div>
      </div>
      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {categories.map(([category, value]) => (
          <div key={category} className="rounded-lg bg-slate-50 p-3">
            <div className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">{category}</div>
            <div className="mt-1 text-2xl font-semibold text-slate-950">{value.toFixed(1)}</div>
          </div>
        ))}
        <div className="rounded-lg bg-emerald-50 p-3">
          <div className="text-xs font-semibold uppercase tracking-[0.14em] text-emerald-700">Positive offsets</div>
          <div className="mt-1 text-2xl font-semibold text-emerald-800">-{result.score_breakdown.positive_offsets.toFixed(1)}</div>
        </div>
      </div>
      <div className="mt-4 space-y-2">
        {evidence.slice(0, 8).map((item) => (
          <div key={`${item.category}-${item.label}`} className="flex items-start justify-between gap-3 rounded-lg border border-slate-200 p-3 text-sm">
            <div>
              <span className="mr-2 rounded bg-slate-100 px-2 py-1 text-xs font-semibold uppercase text-slate-600">{item.category}</span>
              <span className="text-slate-800">{item.label}</span>
            </div>
            <span className="shrink-0 font-semibold text-slate-950">+{item.points.toFixed(1)}</span>
          </div>
        ))}
      </div>
    </section>
  )
}

function DomainPanel({ info }: { info: DomainIntelligence }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4">
      <h2 className="font-semibold">Domain intelligence</h2>
      <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
        <Detail label="Registered domain" value={info.registrable_domain || 'Not found'} />
        <Detail label="DNS resolves" value={yesNo(info.dns_resolves)} />
        <Detail label="Domain age" value={typeof info.domain_age_days === 'number' ? `${info.domain_age_days} days` : 'Not verified'} />
        <Detail label="RDAP lookup" value={yesNo(info.rdap_available)} />
        <Detail label="MX records" value={info.mx_records?.length ? String(info.mx_records.length) : 'None'} />
        <Detail label="NS records" value={info.ns_records?.length ? String(info.ns_records.length) : 'None'} />
        <Detail label="SPF" value={yesNo(info.has_spf)} />
        <Detail label="DMARC" value={yesNo(info.has_dmarc)} />
        <Detail label="Brand similarity" value={info.suspicious_brand_similarity?.length ? info.suspicious_brand_similarity.join(', ') : 'None'} />
      </dl>
    </section>
  )
}

function Metric({ icon, label, value }: { icon: ReactNode; label: string; value: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
      <div className="flex items-center gap-2 text-slate-500">{icon}<span className="text-xs font-semibold uppercase tracking-[0.14em]">{label}</span></div>
      <div className="mt-2 truncate text-lg font-semibold text-slate-950">{value}</div>
    </div>
  )
}

function Panel({ title, empty, items }: { title: string; empty: string; items: string[] }) {
  return (
    <div className="rounded-xl border border-slate-200 p-4">
      <h2 className="font-semibold">{title}</h2>
      {items.length > 0 ? (
        <ul className="mt-3 list-inside list-disc space-y-2 text-sm text-slate-700">
          {items.map((item) => (
            <li key={item} className="break-words">{item}</li>
          ))}
        </ul>
      ) : (
        <p className="mt-3 text-sm text-slate-500">{empty}</p>
      )}
    </div>
  )
}

function Detail({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className="mt-1 break-words font-medium text-slate-900">{value}</dd>
    </div>
  )
}
