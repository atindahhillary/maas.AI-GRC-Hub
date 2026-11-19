'use client'

import { ArrowLeft, ArrowRight } from 'lucide-react'
import { useRef, useState } from 'react'

export interface Step { title: string; sub: string; body: React.ReactNode }

// One form, one step visible at a time. Hidden steps stay in the DOM so every answer is still submitted.
export function Wizard({ steps, action, error }: { steps: Step[]; action: (form: FormData) => Promise<void>; error?: boolean }) {
  const [at, setAt] = useState(0)
  const [busy, setBusy] = useState(false)
  const refs = useRef<(HTMLElement | null)[]>([])
  const last = at === steps.length - 1

  // Checks only the visible step, so the browser can point at the field that is missing.
  const valid = () => [...(refs.current[at]?.querySelectorAll('input') ?? [])].every((i) => i.reportValidity())
  const go = (to: number) => {
    setAt(to)
    requestAnimationFrame(() => refs.current[to]?.querySelector<HTMLElement>('h2')?.focus())
  }

  return (
    // noValidate: the browser would otherwise check hidden steps first and block the submit silently.
    <form
      noValidate
      action={action}
      onSubmit={(e) => {
        if (!valid()) { e.preventDefault(); return }
        if (!last) { e.preventDefault(); go(at + 1); return }
        setBusy(true)
      }}
      className="card mt-8 p-5 sm:p-8"
    >
      <div className="mb-6">
        <div className="mb-2 flex justify-between text-xs font-medium text-soft">
          <span>Step {at + 1} of {steps.length}</span>
          <span>{steps[at].title}</span>
        </div>
        <div className="flex gap-1.5" aria-hidden>
          {steps.map((s, i) => <span key={s.title} className={`h-1.5 flex-1 rounded-full transition-colors ${i <= at ? 'bg-brand' : 'bg-sunk'}`} />)}
        </div>
      </div>

      {steps.map((s, i) => (
        <section key={s.title} ref={(el) => { refs.current[i] = el }} hidden={i !== at} aria-labelledby={`step-${i}`} className="min-h-[22rem] space-y-6">
          <div>
            <h2 id={`step-${i}`} tabIndex={-1} className="text-2xl outline-none">{s.title}</h2>
            <p className="mt-1 text-sm text-soft">{s.sub}</p>
          </div>
          {s.body}
        </section>
      ))}

      {error && <p role="alert" className="mt-4 text-sm text-high">Please fill in the name, sector, size and budget.</p>}

      <div className="mt-8 flex items-center justify-between gap-3 border-t border-line pt-5">
        {at > 0
          ? <button type="button" onClick={() => go(at - 1)} className="btn btn-ghost"><ArrowLeft className="size-4" /> Back</button>
          : <span className="text-xs text-faint">Fields marked * are required.</span>}
        <button disabled={busy} className="btn btn-primary px-5 py-2.5">
          {last ? (busy ? 'Creating' : 'Create workspace') : <>Continue <ArrowRight className="size-4" /></>}
        </button>
      </div>
    </form>
  )
}
