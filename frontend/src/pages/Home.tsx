import { Activity, ArrowRight, Github, Radar } from 'lucide-react'
import { GlassCard } from '../components/GlassCard'

export function Home({ onNavigate }: { onNavigate: (page: string) => void }) {
  return (
    <div className="grid items-center gap-10 lg:grid-cols-[1.05fr_0.95fr]">
      <section className="py-8 lg:py-16">
        <p className="mb-4 text-sm font-semibold uppercase tracking-[0.22em] text-matrix">Bachelor thesis project</p>
        <h1 className="max-w-4xl text-5xl font-semibold leading-tight text-white sm:text-6xl lg:text-7xl">
          Phishing Detection AI Web App
        </h1>
        <p className="mt-6 max-w-2xl text-lg leading-8 text-slate-300">
          A portfolio-ready web application based on Cooper Timmins&apos; thesis, Developing a Python-Based Deep Learning
          Model for Phishing Detection. It analyzes URL text only and returns an honest risk score with explainable signals.
        </p>
        <div className="mt-8 flex flex-wrap gap-3">
          <button onClick={() => onNavigate('analyzer')} className="inline-flex items-center gap-2 rounded-md bg-cyan-300 px-5 py-3 font-semibold text-slate-950 transition hover:bg-cyan-200">
            Analyze URL <ArrowRight size={18} />
          </button>
          <button onClick={() => onNavigate('dashboard')} className="rounded-md border border-white/15 px-5 py-3 font-semibold text-white transition hover:bg-white/10">
            View Results
          </button>
          <a href="https://github.com/Coopy1997/PhishingDetector" className="inline-flex items-center gap-2 rounded-md border border-white/15 px-5 py-3 font-semibold text-white transition hover:bg-white/10">
            <Github size={18} /> View GitHub
          </a>
        </div>
      </section>
      <GlassCard className="relative">
        <div className="absolute right-6 top-6 text-cyan-200">
          <Radar size={34} />
        </div>
        <p className="text-sm uppercase tracking-[0.2em] text-slate-400">Live analysis pipeline</p>
        <div className="mt-8 space-y-5">
          {['URL feature extraction', 'Classifier probability', 'Risk score and explanation'].map((item, index) => (
            <div key={item} className="flex items-center gap-4 rounded-lg border border-white/10 bg-slate-950/35 p-4">
              <span className="grid h-10 w-10 place-items-center rounded-md bg-cyan-300/10 text-cyan-200">{index + 1}</span>
              <span className="font-medium text-slate-100">{item}</span>
            </div>
          ))}
        </div>
        <div className="mt-8 rounded-lg border border-matrix/25 bg-matrix/10 p-4 text-sm text-matrix">
          <Activity className="mb-3" size={20} />
          The app never visits the submitted website, never scrapes HTML, and never calls an external scanning API.
        </div>
      </GlassCard>
    </div>
  )
}
