import type { ReactNode } from 'react'

export function GlassCard({ children, className = '' }: { children: ReactNode; className?: string }) {
  return (
    <section className={`rounded-lg border border-white/10 bg-white/[0.055] p-6 shadow-glow backdrop-blur-xl ${className}`}>
      {children}
    </section>
  )
}
