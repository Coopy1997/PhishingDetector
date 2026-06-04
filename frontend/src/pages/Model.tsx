import { ArrowRight } from 'lucide-react'
import { GlassCard } from '../components/GlassCard'

export function Model() {
  return (
    <div className="space-y-8">
      <div>
        <p className="text-sm font-semibold uppercase tracking-[0.2em] text-cyan-200">Model Architecture</p>
        <h1 className="mt-3 text-4xl font-semibold text-white">Two honest analysis pipelines</h1>
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <GlassCard>
          <h2 className="text-2xl font-semibold text-white">Thesis deep learning model</h2>
          <div className="mt-6 flex flex-wrap items-center gap-3 text-sm">
            {['Input 50 features', 'Dense 32 ReLU', 'Dropout 0.2', 'Dense 16 ReLU', 'Dropout 0.2', 'Sigmoid output'].map((step, index, array) => (
              <span key={step} className="contents">
                <span className="rounded-md border border-cyan-300/25 bg-cyan-300/10 px-3 py-2 text-cyan-100">{step}</span>
                {index < array.length - 1 && <ArrowRight className="text-slate-500" size={16} />}
              </span>
            ))}
          </div>
        </GlassCard>
        <GlassCard>
          <h2 className="text-2xl font-semibold text-white">Deployed web app model</h2>
          <div className="mt-6 flex flex-wrap items-center gap-3 text-sm">
            {['URL-only feature extractor', 'Trained classifier', 'Probability', 'Risk score'].map((step, index, array) => (
              <span key={step} className="contents">
                <span className="rounded-md border border-matrix/25 bg-matrix/10 px-3 py-2 text-matrix">{step}</span>
                {index < array.length - 1 && <ArrowRight className="text-slate-500" size={16} />}
              </span>
            ))}
          </div>
        </GlassCard>
      </div>
      <GlassCard>
        <h2 className="text-2xl font-semibold text-white">Why the deployed model is URL-only</h2>
        <p className="mt-4 max-w-4xl text-lg leading-8 text-slate-300">
          The thesis model was trained on a larger prepared dataset with URL and webpage features. This deployed web app uses
          URL-only features so it can work safely from a pasted URL.
        </p>
      </GlassCard>
    </div>
  )
}
