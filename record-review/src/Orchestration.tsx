import { useEffect, useRef, useState, type CSSProperties } from 'react'
import {
  Network,
  Folders,
  ScanSearch,
  NotebookPen,
  Files,
  CalendarClock,
  BookUser,
  ReceiptText,
  ListTree,
  Link2,
  Tags,
  FileCheck2,
  CheckCircle2,
  Clock3,
  CircleMinus,
  Plus,
  Minus,
  Play,
  Pause,
  RotateCcw,
  ArrowUp,
  SkipBack,
  SkipForward,
  List,
  ArrowUpRight,
  type LucideIcon,
} from 'lucide-react'
import './orchestration.css'

// An illustrated sequence for the fictional IR-284 engagement. All times and changes are authored locally.
const lead = {
  title: 'Swarm lead',
  job: 'Owns the engagement loop',
  icon: Network,
  detail:
    'Admits tickets, enforces scope and budgets, and records every state change. Workers never own finding status.',
}
const groups = [
  {
    title: 'Recon',
    job: 'Maps the surface',
    icon: Folders,
    detail: 'Context-isolated mapping workers index routes, JS chunks, sessions and observed workflows.',
  },
  {
    title: 'Hypothesis testing',
    job: 'Tests promising paths',
    icon: ScanSearch,
    detail:
      'Bounded tickets probe access control, tenant isolation, business logic, input and client behaviour.',
  },
  {
    title: 'Verification',
    job: 'Reproduces the effect',
    icon: NotebookPen,
    detail:
      'A fresh verifier lease derives the check from the claim and only then marks a finding Verified.',
  },
]
type Role = { title: string; job: string; icon: LucideIcon; detail: string }
type Assistant = Role & { slot: number }
const helpers = {
  files: {
    slot: 0,
    title: 'Route mapper',
    job: 'Indexes observed routes',
    icon: Files,
    detail:
      'Maps endpoints from authenticated traffic; inferred routes stay separate from observed ones.',
  },
  dates: {
    slot: 1,
    title: 'Session broker',
    job: 'Acquires fresh logins',
    icon: CalendarClock,
    detail:
      'Gives each persona a lease-bound session and checks identity before any request is sent.',
  },
  owner: {
    slot: 2,
    title: 'Tenant hunter',
    job: 'Tests cross-tenant reads',
    icon: BookUser,
    detail:
      'Replays an owner request under a peer session and preserves the exact response marker.',
  },
  receipt: {
    slot: 3,
    title: 'Control check',
    job: 'Reproduces the effect',
    icon: ReceiptText,
    detail: 'Re-runs the claim with fresh sessions, wrong-object and unauthenticated controls.',
  },
  outline: {
    slot: 4,
    title: 'Report outline',
    job: 'Structures the report',
    icon: ListTree,
    detail:
      'Separates verified effects from candidates, incomplete checks and rejected claims.',
  },
  links: {
    slot: 5,
    title: 'Evidence linker',
    job: 'Binds the proof',
    icon: Link2,
    detail:
      'Attaches each claim to lease-bound request and response digests and its cleanup status.',
  },
  labels: {
    slot: 0,
    title: 'Scope guard',
    job: 'Checks each request',
    icon: Tags,
    detail:
      'Validates origin, path, method and budget before the relay forwards a request.',
  },
  copy: {
    slot: 4,
    title: 'Claims check',
    job: 'Challenges the summary',
    icon: FileCheck2,
    detail: 'Confirms the report states only the effect the independent verifier reproduced.',
  },
} satisfies Record<string, Assistant>
type Key = keyof typeof helpers
type State = 'Working' | 'Waiting' | 'Done' | 'Deleted'
type Change = 'Created' | 'Finished' | 'Deleted' | 'Started'
type Scene = { time: string; who: Key; action: Change; note: string }

const scenes: Scene[] = [
  { time: '14:39:10', who: 'files', action: 'Created', note: 'The route mapper needs the authenticated capture set.' },
  { time: '14:39:16', who: 'dates', action: 'Created', note: 'Two personas need separate fresh sessions.' },
  { time: '14:39:22', who: 'outline', action: 'Created', note: 'The report needs a verified-only outline.' },
  { time: '14:39:29', who: 'owner', action: 'Created', note: 'The export route is ready to test under a peer session.' },
  { time: '14:39:35', who: 'links', action: 'Created', note: 'Waiting for the verifier decision.' },
  { time: '14:39:41', who: 'files', action: 'Finished', note: 'Three export routes are indexed.' },
  { time: '14:39:49', who: 'receipt', action: 'Created', note: 'The peer response is ready to compare.' },
  { time: '14:39:55', who: 'files', action: 'Deleted', note: 'Recon kept the finished route index.' },
  { time: '14:40:03', who: 'labels', action: 'Created', note: 'The route index is ready for a scope check.' },
  { time: '14:40:12', who: 'owner', action: 'Finished', note: 'The peer response carries the owner marker.' },
  { time: '14:40:16', who: 'outline', action: 'Finished', note: 'The report outline is ready.' },
  { time: '14:40:24', who: 'outline', action: 'Deleted', note: 'Verification kept the finished outline.' },
  { time: '14:40:30', who: 'copy', action: 'Created', note: 'The report is ready for a claims check.' },
  { time: '14:40:36', who: 'receipt', action: 'Finished', note: 'Wrong-object and unauthenticated controls deny.' },
  { time: '14:40:44', who: 'links', action: 'Started', note: 'The verifier decision is recorded.' },
]
const firstFrame = 6
const lastFrame = scenes.length - 1
const groupFor = (key: Key) => Math.floor(helpers[key].slot / 2)
const eventIcons = { Created: Plus, Finished: CheckCircle2, Deleted: Minus, Started: Play }
const toneOf = ['intake', 'review', 'writing']

function Marker({ state, word = false }: { state: State; word?: boolean }) {
  const symbol =
    state === 'Working' ? (
      <i />
    ) : state === 'Waiting' ? (
      <Clock3 />
    ) : state === 'Done' ? (
      <CheckCircle2 />
    ) : (
      <CircleMinus />
    )
  return (
    <span className={'or-state or-' + state} title={state}>
      {symbol}
      <span className={word ? '' : 'sr'}>{state}</span>
    </span>
  )
}

function Wires({ active, rows, deleted = -1 }: { active: number; rows: boolean[]; deleted?: number }) {
  const split = rows.length === 2
  return (
    <div className="or-wires" aria-hidden="true">
      <svg viewBox="0 0 100 120" preserveAspectRatio="none">
        {rows.map((visible, i) => {
          const y = ((i + 0.5) * 120) / rows.length
          return (
            visible && (
              <path
                key={i}
                className={
                  i === deleted ? 'or-removed' : active === i || active === -2 ? 'or-highlight' : ''
                }
                d={
                  'M0 60 C' + (split ? '53' : '62') + ' 60 ' + (split ? '47' : '38') + ' ' + y + ' 100 ' + y
                }
                vectorEffect="non-scaling-stroke"
              />
            )
          )
        })}
      </svg>
    </div>
  )
}

export function Orchestration() {
  const [frame, setFrame] = useState(firstFrame)
  const [playing, setPlaying] = useState(() => !matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [selection, select] = useState<Role>(helpers[scenes[firstFrame].who])
  const [list, setList] = useState(false)
  const history = useRef<HTMLDivElement>(null)
  const details = useRef<HTMLDivElement>(null)
  const stage = useRef<HTMLElement>(null)
  const moment = scenes[frame]
  const entries = scenes.slice(0, frame + 1)
  const current = helpers[moment.who]
  const parentOf = (role: Role) =>
    role === lead
      ? -1
      : groups.includes(role)
        ? groups.indexOf(role)
        : Math.floor((role as Assistant).slot / 2)
  const branch = parentOf(selection)
  const parent = selection === lead ? null : groups.includes(selection) ? lead : groups[branch]
  const level = selection === lead ? 'Coordinator' : parent === lead ? 'Lane' : 'Worker'
  const Icon = selection.icon

  const slots: Array<Assistant | null> = Array(6).fill(null)
  const states = new Map<Role, State>()
  for (const entry of entries) {
    const helper = helpers[entry.who]
    const state =
      entry.action === 'Deleted'
        ? 'Deleted'
        : entry.action === 'Finished'
          ? 'Done'
          : entry.action === 'Created' && entry.who === 'links'
            ? 'Waiting'
            : 'Working'
    states.set(helper, state)
    // Keep an outlined placeholder for one beat so the departure is legible.
    slots[helper.slot] = state === 'Deleted' && entry !== moment ? null : helper
  }
  const stateOf = (r: Role) => states.get(r) ?? 'Working'
  const roles = [lead, ...groups, ...slots.filter((s): s is Assistant => !!s && stateOf(s) !== 'Deleted')]
  const born = entries.find((e) => helpers[e.who] === selection)?.time ?? '14:39:00'
  const counts = (state: State) => roles.filter((r) => stateOf(r) === state).length
  const children =
    selection === lead
      ? groups
      : slots.filter((r): r is Assistant => !!r && stateOf(r) !== 'Deleted' && parentOf(r) === branch)

  function seek(index: number, autoplay = false) {
    setPlaying(autoplay && index < lastFrame)
    setFrame(index)
    select(helpers[scenes[index].who])
    if (history.current) history.current.scrollTop = 0
  }
  function inspect(role: Role) {
    setPlaying(false)
    select(role)
    if (innerWidth <= 980)
      requestAnimationFrame(() => {
        details.current?.focus({ preventScroll: true })
        details.current?.scrollIntoView({ block: 'nearest' })
      })
  }
  useEffect(() => {
    if (!playing) return
    const handle = window.setTimeout(() => seek(frame + 1, true), 4800)
    return () => window.clearTimeout(handle)
  }, [playing, frame])
  useEffect(() => {
    const reduce = matchMedia('(prefers-reduced-motion: reduce)')
    const stop = () => setPlaying(false)
    reduce.addEventListener('change', stop)
    document.addEventListener('visibilitychange', stop)
    return () => {
      reduce.removeEventListener('change', stop)
      document.removeEventListener('visibilitychange', stop)
    }
  }, [])

  function tile(role: Role, kind: 'root' | 'agent' | 'leaf') {
    const Symbol = role.icon
    const active = selection === role
    const removed = stateOf(role) === 'Deleted'
    const fresh = role === current && moment.action === 'Created'
    const group = parentOf(role)
    return (
      <button
        type="button"
        key={role.title}
        className={[
          'or-tile',
          'or-' + kind,
          toneOf[group],
          active ? 'or-selected' : '',
          removed ? 'or-absent' : '',
          fresh ? 'or-enter' : '',
        ].join(' ')}
        aria-pressed={active}
        onClick={() => inspect(role)}
        title={role.detail}
      >
        <span className="or-symbol">
          <Symbol size={kind === 'leaf' ? 16 : 18} />
        </span>
        <span className="or-name">{role.title}</span>
        <span className="or-job">{removed ? 'Deleted · ' + moment.time : role.job}</span>
        <Marker state={stateOf(role)} word={kind !== 'leaf'} />
        {fresh && <span className="or-new">New</span>}
      </button>
    )
  }
  const tree = (
    <div className={'or-tree' + (list ? ' or-list' : '')} aria-label="Engagement swarm" role="group">
      <div className="or-columns" aria-hidden="true">
        <span>Swarm lead</span>
        <span>Lanes</span>
        <span>Workers</span>
      </div>
      <div className="or-nodes">
        <div className="or-head">{tile(lead, 'root')}</div>
        <Wires active={branch} rows={[true, true, true]} />
        <div className="or-groups">
          {groups.map((group, i) => {
            const pair = slots.slice(i * 2, i * 2 + 2)
            return (
              <div
                key={group.title}
                className="or-branch"
                role="group"
                aria-label={group.title + ' and workers'}
              >
                {tile(group, 'agent')}
                <Wires
                  rows={pair.map(Boolean)}
                  active={selection === group ? -2 : pair.findIndex((h) => h === selection)}
                  deleted={pair.findIndex((h) => h && stateOf(h) === 'Deleted')}
                />
                <div className="or-leaves">
                  {pair.map((h, j) => (
                    <div className="or-slot" key={j}>
                      {h && tile(h, 'leaf')}
                    </div>
                  ))}
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )

  const ended = frame === lastFrame
  const Toggle = ended ? RotateCcw : playing ? Pause : Play
  return (
    <div className="or-view">
      <div className="pageHeading">
        <div>
          <div className="eyebrow">
            <code>IR-284</code>
            <span />
            Cross-tenant export
          </div>
          <h1>Orchestration</h1>
        </div>
        <div className="or-controls" role="group" aria-label="Replay controls">
          <button
            className="btn"
            aria-label="Previous change"
            title="Previous change"
            disabled={!frame}
            onClick={() => seek(frame - 1)}
          >
            <SkipBack size={16} />
          </button>
          <button className="btn primary" onClick={() => (ended ? seek(0, true) : setPlaying(!playing))}>
            <Toggle size={15} fill={ended ? 'none' : 'currentColor'} />
            <span>{ended ? 'Replay demo' : playing ? 'Pause demo' : 'Play demo'}</span>
          </button>
          <button
            className="btn"
            aria-label="Next change"
            title="Next change"
            disabled={ended}
            onClick={() => seek(frame + 1)}
          >
            <SkipForward size={16} />
          </button>
        </div>
      </div>
      <div className="or-layout">
        <section ref={stage} className="or-panel or-stage" aria-label="Agent hierarchy">
          <div className="or-top">
            <div className="seg">
              <button aria-pressed={!list} onClick={() => setList(false)}>
                <Network size={15} />
                Hierarchy
              </button>
              <button aria-pressed={list} onClick={() => setList(true)}>
                <List size={16} />
                List
              </button>
            </div>
            <div className="or-key">
              {(['Working', 'Waiting', 'Done'] as const).map((s) => (
                <span key={s}>
                  <Marker state={s} />
                  <b>{counts(s)}</b> {s.toLowerCase()}
                </span>
              ))}
            </div>
          </div>
          {tree}
          <div className="or-playbar">
            <span className="or-time">
              <Clock3 size={15} />
              <code>{moment.time} UTC</code>
            </span>
            <div
              className="or-track"
              style={{ '--progress': (frame / lastFrame) * 100 + '%' } as CSSProperties}
            >
              <div className="or-ticks" aria-hidden="true">
                {scenes.map((s, i) => (
                  <i key={s.time} className={i <= frame ? 'past' : ''} />
                ))}
              </div>
              <input
                aria-label="Run timeline"
                type="range"
                min={0}
                max={lastFrame}
                value={frame}
                onChange={(e) => seek(Number(e.target.value))}
                aria-valuetext={moment.time + ' UTC, ' + current.title + ' ' + moment.action.toLowerCase()}
              />
            </div>
            <span className="or-position">
              Change {frame + 1} of {scenes.length}
            </span>
          </div>
        </section>
        <aside className="or-panel or-side" aria-label="Selected agent and run changes">
          <div
            ref={details}
            tabIndex={-1}
            className={'or-info ' + (toneOf[branch] || '')}
            aria-live="polite"
          >
            <div className="bar">
              <span className="or-kind">
                <Icon size={16} />
                {level}
              </span>
              <Marker state={stateOf(selection)} word />
            </div>
            <h2>{selection.title}</h2>
            <p>{selection.detail}</p>
            <dl>
              <div>
                <dt>{parent ? 'Reports to' : 'Direct agents'}</dt>
                <dd>
                  {parent ? (
                    <button className="or-parent" onClick={() => inspect(parent)}>
                      {parent.title}
                      <ArrowUpRight size={14} />
                    </button>
                  ) : (
                    groups.length
                  )}
                </dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd>
                  <code>{born} UTC</code>
                </dd>
              </div>
              {level !== 'Worker' && (
                <div>
                  <dt>{parent ? 'Workers' : 'Swarm size'}</dt>
                  <dd>{parent ? children.length : roles.length}</dd>
                </div>
              )}
              {stateOf(selection) === 'Deleted' && (
                <div>
                  <dt>Deleted</dt>
                  <dd>
                    <code>{moment.time} UTC</code>
                  </dd>
                </div>
              )}
            </dl>
            <button
              className="or-return link"
              onClick={() => {
                const target = stage.current?.querySelector<HTMLButtonElement>('.or-selected')
                target?.focus({ preventScroll: true })
                target?.scrollIntoView({ block: 'center' })
              }}
            >
              <ArrowUp size={14} />
              Back to swarm
            </button>
          </div>
          <div className="or-history">
            <div className="bar">
              <h2>Run changes</h2>
              <span className="muted">UTC</span>
            </div>
            <div className="or-feed" ref={history} role="group" aria-label="Run changes">
              {entries
                .map((event, i) => {
                  const helper = helpers[event.who],
                    ChangeIcon = eventIcons[event.action]
                  return (
                    <button
                      key={event.time}
                      className={'or-entry or-' + event.action}
                      aria-current={i === frame ? 'step' : undefined}
                      onClick={() => seek(i)}
                      title={event.note}
                    >
                      <span className="or-changeIcon">
                        <ChangeIcon size={14} />
                      </span>
                      <span className="or-eventTitle">
                        {helper.title} <span>{event.action.toLowerCase()}</span>
                      </span>
                      <code>{event.time}</code>
                      <span className="or-eventSub">
                        {event.action === 'Created' ? groups[groupFor(event.who)].title : event.note}
                      </span>
                    </button>
                  )
                })
                .reverse()}
            </div>
          </div>
        </aside>
      </div>
    </div>
  )
}
