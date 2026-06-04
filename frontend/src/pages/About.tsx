import { GlassCard } from '../components/GlassCard'

const summary = [
  '235,795 records',
  '56 columns',
  '50 numerical features used in thesis experiment',
  '134,850 phishing websites',
  '100,945 legitimate websites',
]

const limitations = ['Not a replacement for professional security tools', 'URL-only model', 'Should be tested on newer datasets']
const future = ['Raw HTML analysis', 'Screenshot analysis', 'Email content analysis', 'Browser extension', 'Real-time security dashboard']

export function About() {
  return (
    <div className="space-y-8">
      <div>
        <p className="text-sm font-semibold uppercase tracking-[0.2em] text-cyan-200">About the thesis</p>
        <h1 className="mt-3 text-4xl font-semibold text-white">Developing a Python-Based Deep Learning Model for Phishing Detection</h1>
      </div>
      <GlassCard>
        <dl className="grid gap-5 md:grid-cols-2">
          <div>
            <dt className="text-sm text-slate-400">Author</dt>
            <dd className="mt-1 text-xl font-semibold text-white">Cooper Timmins</dd>
          </div>
          <div>
            <dt className="text-sm text-slate-400">Supervisor</dt>
            <dd className="mt-1 text-xl font-semibold text-white">Janusz Korniak, PhD</dd>
          </div>
        </dl>
      </GlassCard>
      <div className="grid gap-6 lg:grid-cols-3">
        <GlassCard>
          <h2 className="text-xl font-semibold text-white">Dataset summary</h2>
          <ul className="mt-5 space-y-3 text-slate-300">
            {summary.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </GlassCard>
        <GlassCard>
          <h2 className="text-xl font-semibold text-white">Limitations</h2>
          <ul className="mt-5 space-y-3 text-slate-300">
            {limitations.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </GlassCard>
        <GlassCard>
          <h2 className="text-xl font-semibold text-white">Future work</h2>
          <ul className="mt-5 space-y-3 text-slate-300">
            {future.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </GlassCard>
      </div>
    </div>
  )
}
