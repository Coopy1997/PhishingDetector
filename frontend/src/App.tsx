import { useMemo, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import {
  ArrowRight,
  BadgeCheck,
  Ban,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Clock,
  ExternalLink,
  Eye,
  Fingerprint,
  Globe,
  Info,
  Link2,
  ListChecks,
  Loader2,
  LockKeyhole,
  Radar,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  ShieldX,
  Sparkles,
  TriangleAlert,
} from 'lucide-react'
import { analyzeUrl } from './services/api'
import type { AnalyzeResponse, DomainIntelligence, ScoreEvidence } from './types'

const examples = [
  {
    label: 'Known safe',
    url: 'https://www.google.com',
  },
  {
    label: 'Business site',
    url: 'https://www.microsoft.com',
  },
  {
    label: 'Suspicious sample',
    url: 'http://login-verify-account-security.example.com/update?session=12345',
  },
]

const checks = [
  ['URL patterns', 'Looks for tricks in the link text'],
  ['Live page check', 'Safely visits the page without submitting data'],
  ['Redirects', 'Follows where the link sends visitors'],
  ['TLS certificate', 'Checks whether encryption is present'],
  ['Login forms', 'Finds password and credential fields'],
  ['Domain records', 'Checks DNS, MX, SPF, DMARC, and age'],
  ['Brand lookalikes', 'Flags possible impersonation'],
  ['Security headers', 'Reviews common browser protections'],
]

type VerdictTone = 'safe' | 'caution' | 'danger'

function verdict(score: number) {
  if (score >= 75) {
    return {
      label: 'Looks safe',
      shortLabel: 'Safe',
      tone: 'safe' as VerdictTone,
      icon: ShieldCheck,
      action: 'You can continue, but still avoid entering sensitive information unless you expected this link.',
      plain: 'This link has strong trust signals and only minor issues.',
    }
  }
  if (score >= 45) {
    return {
      label: 'Use caution',
      shortLabel: 'Caution',
      tone: 'caution' as VerdictTone,
      icon: ShieldQuestion,
      action: 'Do not enter passwords or payment details until you verify the sender and domain.',
      plain: 'This link has mixed signals. It may be legitimate, but it deserves a closer look.',
    }
  }
  return {
    label: 'High risk',
    shortLabel: 'Risky',
    tone: 'danger' as VerdictTone,
    icon: ShieldX,
    action: 'Do not sign in, pay, download files, or share personal information on this page.',
    plain: 'This link triggered multiple phishing-risk signals.',
  }
}

function verdictClasses(tone: VerdictTone) {
  if (tone === 'safe') {
    return {
      card: 'border-emerald-300 bg-emerald-50 text-emerald-950',
      badge: 'bg-emerald-700 text-white',
      bar: 'bg-emerald-600',
      soft: 'bg-emerald-100 text-emerald-950',
    }
  }
  if (tone === 'caution') {
    return {
      card: 'border-amber-300 bg-amber-50 text-amber-950',
      badge: 'bg-amber-700 text-white',
      bar: 'bg-amber-500',
      soft: 'bg-amber-100 text-amber-950',
    }
  }
  return {
    card: 'border-rose-300 bg-rose-50 text-rose-950',
    badge: 'bg-rose-700 text-white',
    bar: 'bg-rose-600',
    soft: 'bg-rose-100 text-rose-950',
  }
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

function humanize(text: string) {
  return text
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (letter) => letter.toUpperCase())
}

function explainRiskFactor(item: string) {
  const explanations: Record<string, string> = {
    suspicious_keywords: 'The link uses words often seen in phishing pages, such as login, verify, account, or security.',
    unreachable: 'The scanner could not load the website, so it receives less trust.',
    dns_not_resolving: 'The domain does not currently point to a public server.',
    missing_ns_records: 'The registered domain has missing or unusual nameserver records.',
    typosquatting_similarity: 'The domain is visually similar to a well-known brand.',
    brand_impersonation_domain: 'The domain appears designed to look like another company.',
    url_shortener: 'A shortened URL hides the real destination.',
    ip_address_host: 'The link uses a raw IP address instead of a normal domain name.',
    at_symbol: 'The @ symbol can hide the real destination in a URL.',
    punycode_hostname: 'The domain may use lookalike international characters.',
  }
  return explanations[item] ?? humanize(item)
}

function actionSteps(result: AnalyzeResponse) {
  if (result.trust_score >= 75) {
    return ['Check the browser address bar before signing in.', 'Use a password manager to confirm the domain matches.', 'Avoid downloads unless you expected this page.']
  }
  if (result.trust_score >= 45) {
    return ['Open the company website by typing it yourself instead of using this link.', 'Ask the sender to confirm they sent it.', 'Do not enter passwords, bank details, or one-time codes yet.']
  }
  return ['Close the page if you already opened it.', 'Do not enter credentials, payment details, or recovery codes.', 'Report the message to your email or workplace security team.']
}

function topFindings(result: AnalyzeResponse) {
  const evidence = result.score_breakdown.evidence ?? []
  const warningFindings = result.warnings.slice(0, 2).map((warning) => ({
    category: 'warning',
    label: warning,
    severity: 'medium',
    points: 0,
  }))
  return [...evidence.slice(0, 4), ...warningFindings].slice(0, 5)
}

export default function App() {
  const [url, setUrl] = useState(examples[0].url)
  const [result, setResult] = useState<AnalyzeResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const currentVerdict = useMemo(() => verdict(result?.trust_score ?? 0), [result])
  const VerdictIcon = currentVerdict.icon
  const classes = verdictClasses(currentVerdict.tone)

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
    <main className="min-h-screen bg-[#f6f8fb] text-slate-950">
      <section className="sticky top-0 z-20 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4">
          <div className="flex items-center gap-3">
            <span className="grid h-11 w-11 place-items-center rounded-lg bg-slate-950 text-white shadow-sm">
              <Fingerprint size={23} />
            </span>
            <div>
              <div className="text-lg font-semibold tracking-tight">LinkScope</div>
              <div className="text-xs font-medium uppercase tracking-[0.18em] text-slate-500">Phishing Checker</div>
            </div>
          </div>
          <div className="hidden items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-4 py-2 text-sm font-medium text-slate-700 sm:flex">
            <Clock size={16} /> Live trust scoring
          </div>
        </div>
      </section>

      <section className="mx-auto grid max-w-7xl gap-8 px-5 py-8 lg:grid-cols-[0.9fr_1.1fr] lg:py-12">
        <div className="space-y-6">
          <div>
            <p className="mb-4 text-sm font-semibold uppercase tracking-[0.2em] text-teal-700">Full service link investigation</p>
            <h1 className="max-w-3xl text-4xl font-semibold tracking-tight text-slate-950 sm:text-6xl">
              Know if a link is safe before you click deeper.
            </h1>
            <p className="mt-5 max-w-2xl text-lg leading-8 text-slate-600">
              Paste any URL to get a clear trust score, a plain-English verdict, and the exact warning signs behind it.
            </p>
          </div>

          <form onSubmit={submit} className="rounded-xl border border-slate-200 bg-white p-3 shadow-sm">
            <div className="flex flex-col gap-3 sm:flex-row">
              <label className="relative flex-1">
                <span className="sr-only">URL to scan</span>
                <Link2 className="absolute left-4 top-1/2 -translate-y-1/2 text-slate-400" size={20} />
                <input
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  className="h-14 w-full rounded-lg border border-slate-200 bg-slate-50 pl-12 pr-4 text-base outline-none transition placeholder:text-slate-400 focus:border-slate-950 focus:bg-white focus:ring-4 focus:ring-slate-200"
                  placeholder="https://example.com/login"
                  inputMode="url"
                  autoComplete="url"
                />
              </label>
              <button
                type="submit"
                disabled={loading}
                className="inline-flex h-14 min-w-36 items-center justify-center gap-2 rounded-lg bg-slate-950 px-6 font-semibold text-white transition hover:bg-slate-800 focus:outline-none focus:ring-4 focus:ring-slate-300 disabled:cursor-wait disabled:opacity-70"
              >
                {loading ? <Loader2 className="animate-spin" size={19} /> : <Search size={19} />}
                {loading ? 'Scanning' : 'Scan link'}
              </button>
            </div>
            <div className="mt-3 grid gap-2 sm:grid-cols-3">
              {examples.map((example) => (
                <button
                  key={example.url}
                  type="button"
                  onClick={() => setUrl(example.url)}
                  className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-left text-xs font-medium text-slate-700 transition hover:border-slate-300 hover:bg-white"
                >
                  <span className="block text-[11px] uppercase tracking-[0.12em] text-slate-500">{example.label}</span>
                  <span className="mt-1 block truncate">{example.url}</span>
                </button>
              ))}
            </div>
          </form>

          {error && (
            <div className="flex items-start gap-3 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm font-medium text-rose-800">
              <TriangleAlert size={18} className="mt-0.5 shrink-0" />
              {error}
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            {checks.map(([check, description]) => (
              <div key={check} className="flex items-start gap-3 rounded-lg border border-slate-200 bg-white p-4 text-sm text-slate-700">
                <CheckCircle2 size={18} className="mt-0.5 shrink-0 text-teal-700" />
                <div>
                  <div className="font-semibold text-slate-900">{check}</div>
                  <div className="mt-1 text-slate-500">{description}</div>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-2xl border border-slate-200 bg-white p-4 shadow-xl shadow-slate-200/70 sm:p-6">
          {!result && !loading && <PreviewPanel />}

          {loading && (
            <div className="grid min-h-[560px] place-items-center text-center">
              <div>
                <Loader2 className="mx-auto animate-spin text-slate-950" size={44} />
                <h2 className="mt-5 text-2xl font-semibold">Inspecting link</h2>
                <p className="mt-2 max-w-md text-slate-600">Checking the destination, domain records, redirects, forms, TLS, page structure, and suspicious URL patterns.</p>
              </div>
            </div>
          )}

          {result && (
            <div className="space-y-6">
              {result.inspection.cache_hit === true && (
                <Notice icon={<Clock size={18} />} tone="info" title="Recent result reused" text="This report came from the short-term scan cache, so it loaded faster." />
              )}

              <section className={`rounded-xl border p-5 ${classes.card}`}>
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div>
                    <span className={`inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-sm font-semibold ${classes.badge}`}>
                      <VerdictIcon size={17} /> {currentVerdict.label}
                    </span>
                    <div className="mt-4 flex items-end gap-3">
                      <div className="text-6xl font-semibold tracking-tight">{result.trust_score}</div>
                      <div className="pb-2 text-sm font-semibold uppercase tracking-[0.14em]">Trust score</div>
                    </div>
                    <p className="mt-3 max-w-xl text-base font-medium">{currentVerdict.plain}</p>
                  </div>
                  <div className="rounded-lg border border-white/70 bg-white px-4 py-3 text-right text-slate-900 shadow-sm">
                    <div className="text-sm font-medium text-slate-600">Risk score</div>
                    <div className="text-2xl font-semibold">{result.risk_score}</div>
                  </div>
                </div>
                <div className="mt-5 h-3 overflow-hidden rounded-full bg-white">
                  <div className={`h-full rounded-full ${classes.bar}`} style={{ width: `${result.trust_score}%` }} />
                </div>
                <p className="mt-4 text-sm font-semibold">{result.summary}</p>
              </section>

              <Notice icon={<Ban size={18} />} tone={currentVerdict.tone} title="Recommended action" text={currentVerdict.action} />

              <section className="grid gap-3 sm:grid-cols-3">
                <Metric icon={<LockKeyhole size={18} />} label="Encryption" value={friendlyTls(valueOf(result, 'tls_valid'))} helper="HTTPS certificate status" />
                <Metric icon={<Globe size={18} />} label="Website loads" value={valueOf(result, 'reachable')} helper="Whether the scanner reached it" />
                <Metric icon={<ExternalLink size={18} />} label="Redirects" value={valueOf(result, 'redirect_count')} helper="How many jumps happened" />
              </section>

              <ActionPanel steps={actionSteps(result)} />
              <FindingsPanel findings={topFindings(result)} />
              <ReasonPanel reasons={result.reasons} />
              <ScorePanel result={result} />

              <section className="grid gap-4 md:grid-cols-2">
                <ReadablePanel icon={<ShieldAlert size={18} />} title="Warnings" empty="No major warnings from the live inspection." items={result.warnings} tone="warning" />
                <ReadablePanel icon={<BadgeCheck size={18} />} title="Good signs" empty="No positive signals were collected." items={result.positives} tone="positive" />
                <ReadablePanel icon={<ListChecks size={18} />} title="Risk factors explained" empty="No named risk factors were triggered." items={stringList(result, 'risk_factors').map(explainRiskFactor)} tone="neutral" />
                <ReadablePanel icon={<ArrowRight size={18} />} title="Redirect path" empty="No redirects were followed." items={stringList(result, 'redirect_chain')} tone="neutral" />
              </section>

              <TechnicalPanel result={result} />
              <DomainPanel info={domainInfo(result)} />
            </div>
          )}
        </div>
      </section>
    </main>
  )
}

function PreviewPanel() {
  return (
    <div className="flex min-h-[560px] flex-col justify-between gap-6">
      <div className="rounded-xl bg-slate-950 p-6 text-white">
        <Radar className="mb-8 text-teal-300" size={40} />
        <h2 className="text-3xl font-semibold">Your report will be easy to read.</h2>
        <p className="mt-3 text-slate-300">
          The scanner turns technical checks into a clear verdict, recommended action, top findings, and supporting evidence.
        </p>
      </div>
      <div className="grid gap-3">
        {[
          ['Verdict first', 'Safe, caution, or high risk'],
          ['Plain explanations', 'No raw security jargon required'],
          ['Evidence trail', 'See exactly what changed the score'],
          ['Next steps', 'Know what to do after the scan'],
        ].map(([item, description]) => (
          <div key={item} className="flex items-center justify-between rounded-lg border border-slate-200 bg-slate-50 p-4">
            <div>
              <div className="font-semibold text-slate-800">{item}</div>
              <div className="text-sm text-slate-500">{description}</div>
            </div>
            <ChevronRight size={18} className="text-slate-400" />
          </div>
        ))}
      </div>
    </div>
  )
}

function Notice({ icon, tone, title, text }: { icon: ReactNode; tone: VerdictTone | 'info'; title: string; text: string }) {
  const styles = {
    safe: 'border-emerald-200 bg-emerald-50 text-emerald-950',
    caution: 'border-amber-200 bg-amber-50 text-amber-950',
    danger: 'border-rose-200 bg-rose-50 text-rose-950',
    info: 'border-blue-200 bg-blue-50 text-blue-950',
  }[tone]
  return (
    <div className={`flex items-start gap-3 rounded-xl border p-4 ${styles}`}>
      <div className="mt-0.5 shrink-0">{icon}</div>
      <div>
        <h2 className="font-semibold">{title}</h2>
        <p className="mt-1 text-sm leading-6">{text}</p>
      </div>
    </div>
  )
}

function ActionPanel({ steps }: { steps: string[] }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-slate-50 p-4">
      <div className="flex items-center gap-2">
        <Sparkles size={18} className="text-teal-700" />
        <h2 className="font-semibold">What you should do now</h2>
      </div>
      <ol className="mt-4 grid gap-3">
        {steps.map((step, index) => (
          <li key={step} className="flex gap-3 rounded-lg bg-white p-3 text-sm text-slate-700">
            <span className="grid h-6 w-6 shrink-0 place-items-center rounded-full bg-slate-950 text-xs font-semibold text-white">{index + 1}</span>
            <span>{step}</span>
          </li>
        ))}
      </ol>
    </section>
  )
}

function FindingsPanel({ findings }: { findings: ScoreEvidence[] }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4">
      <div className="flex items-center gap-2">
        <Eye size={18} className="text-slate-600" />
        <h2 className="font-semibold">Top findings</h2>
      </div>
      <div className="mt-4 space-y-2">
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
    <div className={`rounded-lg border p-3 ${style}`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <span className="rounded-full bg-white px-2.5 py-1 text-xs font-semibold uppercase tracking-[0.12em]">{severity}</span>
          <p className="mt-2 text-sm font-medium">{item.label}</p>
        </div>
        {item.points > 0 && <span className="text-sm font-semibold">+{item.points.toFixed(1)} risk</span>}
      </div>
    </div>
  )
}

function ReasonPanel({ reasons }: { reasons: string[] }) {
  return (
    <section>
      <div className="flex items-center gap-2">
        <CircleHelp size={18} className="text-slate-600" />
        <h2 className="text-lg font-semibold">Why this score?</h2>
      </div>
      <div className="mt-3 space-y-2">
        {reasons.map((reason) => (
          <div key={reason} className="flex gap-3 rounded-lg border border-slate-200 bg-slate-50 p-3 text-sm text-slate-700">
            <Info size={16} className="mt-0.5 shrink-0 text-slate-500" />
            <span>{reason}</span>
          </div>
        ))}
      </div>
    </section>
  )
}

function ScorePanel({ result }: { result: AnalyzeResponse }) {
  const categories = Object.entries(result.score_breakdown.category_scores ?? {})
  const evidence = result.score_breakdown.evidence ?? []
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-semibold">Score details</h2>
          <p className="mt-1 text-sm text-slate-500">Higher numbers add risk. Good signals subtract risk.</p>
        </div>
        <div className="text-sm text-slate-500">Scan {result.scan_id.slice(0, 8)} - {new Date(result.scanned_at).toLocaleString()}</div>
      </div>
      <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {categories.map(([category, value]) => (
          <div key={category} className="rounded-lg border border-slate-200 bg-slate-50 p-3">
            <div className="text-xs font-semibold uppercase tracking-[0.14em] text-slate-500">{humanize(category)}</div>
            <div className="mt-1 text-2xl font-semibold text-slate-950">{value.toFixed(1)}</div>
          </div>
        ))}
        <div className="rounded-lg border border-teal-200 bg-teal-50 p-3">
          <div className="text-xs font-semibold uppercase tracking-[0.14em] text-teal-800">Good-signal credit</div>
          <div className="mt-1 text-2xl font-semibold text-teal-950">-{result.score_breakdown.positive_offsets.toFixed(1)}</div>
        </div>
      </div>
      <div className="mt-4 space-y-2">
        {evidence.slice(0, 8).map((item) => (
          <div key={`${item.category}-${item.label}`} className="flex items-start justify-between gap-3 rounded-lg border border-slate-200 p-3 text-sm">
            <div>
              <span className="mr-2 rounded bg-slate-100 px-2 py-1 text-xs font-semibold uppercase text-slate-600">{humanize(item.category)}</span>
              <span className="text-slate-800">{item.label}</span>
            </div>
            <span className="shrink-0 font-semibold text-slate-950">+{item.points.toFixed(1)}</span>
          </div>
        ))}
      </div>
    </section>
  )
}

function TechnicalPanel({ result }: { result: AnalyzeResponse }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-slate-50 p-4">
      <div className="flex items-center gap-2">
        <Info size={18} className="text-slate-600" />
        <h2 className="font-semibold">Technical inspection</h2>
      </div>
      <p className="mt-1 text-sm text-slate-500">These details are useful when you want to audit the scan more closely.</p>
      <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
        <Detail label="Final URL" value={result.final_url || 'No redirect target'} helper="Where the scan ended after redirects." />
        <Detail label="HTTP status" value={valueOf(result, 'status_code')} helper="The website response code, if reachable." />
        <Detail label="Page title" value={valueOf(result, 'page_title')} helper="Title shown by the loaded page." />
        <Detail label="Content type" value={valueOf(result, 'content_type')} helper="The kind of content returned." />
        <Detail label="Forms found" value={valueOf(result, 'forms_count')} helper="Forms can ask for information." />
        <Detail label="Password fields" value={valueOf(result, 'password_fields')} helper="Password boxes increase sensitivity." />
        <Detail label="Credential fields" value={valueOf(result, 'credential_fields')} helper="Possible username or login inputs." />
        <Detail label="URL brand impersonation" value={valueOf(result, 'url_brand_impersonation')} helper="Whether the URL resembles a known brand." />
        <Detail label="Page brand mismatch" value={valueOf(result, 'brand_mismatch')} helper="Whether page text conflicts with the domain." />
        <Detail label="External form actions" value={valueOf(result, 'external_form_actions')} helper="Forms posting data to another domain." />
        <Detail label="Missing headers" value={Array.isArray(result.inspection.missing_security_headers) ? result.inspection.missing_security_headers.join(', ') || 'None' : 'Not found'} helper="Common browser security headers absent from the page." />
      </dl>
    </section>
  )
}

function DomainPanel({ info }: { info: DomainIntelligence }) {
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4">
      <div className="flex items-center gap-2">
        <Globe size={18} className="text-slate-600" />
        <h2 className="font-semibold">Domain intelligence</h2>
      </div>
      <p className="mt-1 text-sm text-slate-500">Domain records help show whether a site looks established and properly configured.</p>
      <dl className="mt-4 grid gap-3 text-sm sm:grid-cols-2">
        <Detail label="Registered domain" value={info.registrable_domain || 'Not found'} helper="The main domain behind the link." />
        <Detail label="DNS resolves" value={yesNo(info.dns_resolves)} helper="Whether the domain points to a server." />
        <Detail label="Domain age" value={typeof info.domain_age_days === 'number' ? `${info.domain_age_days} days` : 'Not verified'} helper="Older domains are not always safe, but new domains can be risky." />
        <Detail label="RDAP lookup" value={yesNo(info.rdap_available)} helper="Whether registration data was available." />
        <Detail label="MX records" value={info.mx_records?.length ? String(info.mx_records.length) : 'None'} helper="Mail records for the domain." />
        <Detail label="NS records" value={info.ns_records?.length ? String(info.ns_records.length) : 'None'} helper="Nameserver records for the domain." />
        <Detail label="SPF" value={yesNo(info.has_spf)} helper="Email anti-spoofing record." />
        <Detail label="DMARC" value={yesNo(info.has_dmarc)} helper="Email domain protection policy." />
        <Detail label="Brand similarity" value={info.suspicious_brand_similarity?.length ? info.suspicious_brand_similarity.join(', ') : 'None'} helper="Known brands this domain resembles." />
      </dl>
    </section>
  )
}

function Metric({ icon, label, value, helper }: { icon: ReactNode; label: string; value: string; helper: string }) {
  return (
    <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
      <div className="flex items-center gap-2 text-slate-500">{icon}<span className="text-xs font-semibold uppercase tracking-[0.14em]">{label}</span></div>
      <div className="mt-2 truncate text-lg font-semibold text-slate-950">{value}</div>
      <div className="mt-1 text-xs text-slate-500">{helper}</div>
    </div>
  )
}

function ReadablePanel({ icon, title, empty, items, tone }: { icon: ReactNode; title: string; empty: string; items: string[]; tone: 'warning' | 'positive' | 'neutral' }) {
  const color = tone === 'warning'
    ? 'text-amber-800'
    : tone === 'positive'
      ? 'text-teal-800'
      : 'text-slate-700'

  return (
    <div className="rounded-xl border border-slate-200 p-4">
      <div className={`flex items-center gap-2 ${color}`}>
        {icon}
        <h2 className="font-semibold text-slate-950">{title}</h2>
      </div>
      {items.length > 0 ? (
        <ul className="mt-3 space-y-2 text-sm text-slate-700">
          {items.map((item) => (
            <li key={item} className="flex gap-2 break-words">
              <span className="mt-2 h-1.5 w-1.5 shrink-0 rounded-full bg-current" />
              <span>{item}</span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-3 text-sm text-slate-500">{empty}</p>
      )}
    </div>
  )
}

function Detail({ label, value, helper }: { label: string; value: string; helper?: string }) {
  return (
    <div className="rounded-lg bg-white p-3">
      <dt className="text-slate-500">{label}</dt>
      <dd className="mt-1 break-words font-medium text-slate-900">{value}</dd>
      {helper && <dd className="mt-1 text-xs leading-5 text-slate-500">{helper}</dd>}
    </div>
  )
}

function friendlyTls(value: string) {
  if (value === 'Yes') return 'Valid'
  if (value === 'No') return 'Invalid'
  return value
}
