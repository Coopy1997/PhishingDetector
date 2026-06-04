import { useState } from 'react'

export function ImageSlot({ file, title }: { file: string; title: string }) {
  const [available, setAvailable] = useState(true)
  const src = `/images/${file}`

  if (!available) {
    return (
      <div className="flex aspect-[16/10] items-center justify-center rounded-lg border border-dashed border-cyan-300/25 bg-slate-950/40 text-center text-sm text-slate-400">
        <span>{title}<br />{file}</span>
      </div>
    )
  }

  return (
    <img
      src={src}
      alt={title}
      onError={() => setAvailable(false)}
      className="aspect-[16/10] w-full rounded-lg border border-white/10 object-cover"
    />
  )
}
