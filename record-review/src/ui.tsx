import { useEffect, useRef, type ReactNode } from 'react'
import {
  ArrowRight,
  BadgeCheck,
  CircleDashed,
  CircleSlash,
  CircleX,
  FileText,
  Layers,
  ClipboardList,
  Stamp,
  X,
  type LucideIcon,
} from 'lucide-react'
import { type State } from './records'
export const pages = [
  'Overview',
  'Orchestration',
  'Asset Graph',
  'Investigation',
  'Activity',
  'Coverage',
  'Evidence',
  'Cases',
  'Report',
] as const
export type Page = (typeof pages)[number]
export const pageSlug = (page: Page) => page.toLowerCase().replaceAll(' ', '-')
export const href = (page: Page, id = '', extra = '') =>
  '#/' + pageSlug(page) + (id ? '/' + encodeURIComponent(id) : '') + extra
export const iconFor: Record<string, LucideIcon> = {
  Source: FileText,
  Check: Layers,
  Decision: Stamp,
  'Follow-up': ClipboardList,
}
export const symbols: Record<State, LucideIcon> = {
  Verified: BadgeCheck,
  Candidate: CircleDashed,
  Incomplete: CircleSlash,
  Rejected: CircleX,
}
export const color = (s: string) => s.toLowerCase()
export function Status({ state }: { state: State }) {
  const Icon = symbols[state]
  return (
    <span className={'status ' + color(state)}>
      <Icon size={15} />
      {state}
    </span>
  )
}
export function ButtonLink({
  children,
  to,
  sub = false,
}: {
  children: ReactNode
  to: string
  sub?: boolean
}) {
  return (
    <a className={sub ? 'btn' : 'btn primary'} href={to}>
      {children}
      <ArrowRight size={16} />
    </a>
  )
}
export function Modal({
  close,
  children,
  title,
}: {
  close: () => void
  children: ReactNode
  title: string
}) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current!
    dialog.showModal()
    return () => dialog.close()
  }, [])
  return (
    <dialog
      aria-label={title}
      ref={ref}
      onCancel={close}
      onClick={(e) => {
        if (e.target === ref.current) close()
      }}
    >
      <div className="dialogBody">
        <div className="bar">
          <h2>{title}</h2>
          <button className="icon" aria-label="Close dialog" onClick={close}>
            <X />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  )
}
export function csv(name: string, rows: string[][]) {
  const url = URL.createObjectURL(
    new Blob(
      [rows.map((row) => row.map((cell) => '"' + cell.replaceAll('"', '""') + '"').join(',')).join('\r\n')],
      { type: 'text/csv' },
    ),
  )
  const a = document.createElement('a')
  a.href = url
  a.download = 'DEMO-' + name + '.csv'
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}
export function Crumb({ to, label }: { to: string; label: string }) {
  return (
    <a href={to} className="link back">
      ← {label}
    </a>
  )
}
export function Empty({ clear, label = 'No matching findings' }: { clear: () => void; label?: string }) {
  return (
    <div className="empty">
      <b>{label}</b>
      <button className="btn" onClick={clear}>
        Clear filters
      </button>
    </div>
  )
}
