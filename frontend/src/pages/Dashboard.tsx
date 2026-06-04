import { BarChart, Bar, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { GlassCard } from '../components/GlassCard'
import { ImageSlot } from '../components/ImageSlot'

const metrics = [
  { label: 'Logistic Regression accuracy', value: '99.987%' },
  { label: 'Deep Learning accuracy', value: '99.996%' },
  { label: 'Logistic Regression false positives', value: '6' },
  { label: 'Deep Learning false positives', value: '2' },
  { label: 'Missed phishing websites', value: '0' },
]

const chartData = [
  { model: 'Logistic Regression', accuracy: 99.987, falsePositives: 6, missedPhishing: 0 },
  { model: 'Deep Learning', accuracy: 99.996, falsePositives: 2, missedPhishing: 0 },
]

export function Dashboard() {
  return (
    <div className="space-y-8">
      <div>
        <p className="text-sm font-semibold uppercase tracking-[0.2em] text-cyan-200">Thesis Results</p>
        <h1 className="mt-3 text-4xl font-semibold text-white">Experiment comparison dashboard</h1>
      </div>
      <div className="grid gap-4 md:grid-cols-5">
        {metrics.map((metric) => (
          <GlassCard key={metric.label} className="p-5">
            <div className="text-3xl font-semibold text-white">{metric.value}</div>
            <div className="mt-2 text-sm text-slate-400">{metric.label}</div>
          </GlassCard>
        ))}
      </div>
      <GlassCard>
        <div className="h-80">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.08)" />
              <XAxis dataKey="model" stroke="#94a3b8" />
              <YAxis stroke="#94a3b8" />
              <Tooltip contentStyle={{ background: '#0d1b2f', border: '1px solid rgba(255,255,255,0.12)', color: '#fff' }} />
              <Legend />
              <Bar dataKey="accuracy" fill="#2ee9ff" radius={[6, 6, 0, 0]} />
              <Bar dataKey="falsePositives" fill="#44f29b" radius={[6, 6, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </GlassCard>
      <GlassCard>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[620px] text-left text-sm">
            <thead className="text-slate-400">
              <tr>
                <th className="border-b border-white/10 py-3">Model</th>
                <th className="border-b border-white/10 py-3">Accuracy</th>
                <th className="border-b border-white/10 py-3">False positives</th>
                <th className="border-b border-white/10 py-3">Missed phishing websites</th>
              </tr>
            </thead>
            <tbody>
              {chartData.map((row) => (
                <tr key={row.model}>
                  <td className="border-b border-white/[0.08] py-4 font-medium text-white">{row.model}</td>
                  <td className="border-b border-white/[0.08] py-4">{row.accuracy}%</td>
                  <td className="border-b border-white/[0.08] py-4">{row.falsePositives}</td>
                  <td className="border-b border-white/[0.08] py-4">{row.missedPhishing}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </GlassCard>
      <div className="grid gap-5 md:grid-cols-2">
        <ImageSlot file="training_accuracy.png" title="Training accuracy" />
        <ImageSlot file="training_loss.png" title="Training loss" />
        <ImageSlot file="confusion_matrix_baseline.png" title="Baseline confusion matrix" />
        <ImageSlot file="confusion_matrix_deep_learning.png" title="Deep learning confusion matrix" />
      </div>
    </div>
  )
}
