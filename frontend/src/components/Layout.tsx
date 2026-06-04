import { ShieldCheck } from 'lucide-react'
import type { ReactNode } from 'react'

const links = [
  { id: 'home', label: 'Home' },
  { id: 'analyzer', label: 'Analyze' },
  { id: 'dashboard', label: 'Results' },
  { id: 'model', label: 'Model' },
  { id: 'about', label: 'Thesis' },
]

interface LayoutProps {
  page: string
  onNavigate: (page: string) => void
  children: ReactNode
}

export function Layout({ page, onNavigate, children }: LayoutProps) {
  return (
    <div className="min-h-screen overflow-hidden bg-midnight text-slate-100">
      <div className="pointer-events-none fixed inset-0 bg-[linear-gradient(rgba(46,233,255,0.06)_1px,transparent_1px),linear-gradient(90deg,rgba(46,233,255,0.06)_1px,transparent_1px)] bg-[size:44px_44px]" />
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(circle_at_20%_15%,rgba(46,233,255,0.18),transparent_28%),radial-gradient(circle_at_80%_8%,rgba(68,242,155,0.12),transparent_26%)]" />
      <header className="relative z-10 border-b border-white/10 bg-midnight/80 backdrop-blur-xl">
        <nav className="mx-auto flex max-w-7xl flex-col gap-4 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <button onClick={() => onNavigate('home')} className="flex items-center gap-3 text-left">
            <span className="grid h-10 w-10 place-items-center rounded-lg border border-cyan-300/30 bg-cyan-300/10 text-cyan-200">
              <ShieldCheck size={22} />
            </span>
            <span>
              <span className="block text-sm font-semibold uppercase tracking-[0.18em] text-cyan-200">Phishing Detection</span>
              <span className="block text-xs text-slate-400">AI Thesis Demo</span>
            </span>
          </button>
          <div className="flex flex-wrap gap-2">
            {links.map((link) => (
              <button
                key={link.id}
                onClick={() => onNavigate(link.id)}
                className={`rounded-md px-3 py-2 text-sm transition ${
                  page === link.id ? 'bg-cyan-300/15 text-cyan-100' : 'text-slate-300 hover:bg-white/[0.08] hover:text-white'
                }`}
              >
                {link.label}
              </button>
            ))}
          </div>
        </nav>
      </header>
      <main className="relative z-10 mx-auto min-h-[calc(100vh-82px)] max-w-7xl px-5 py-10">{children}</main>
    </div>
  )
}
