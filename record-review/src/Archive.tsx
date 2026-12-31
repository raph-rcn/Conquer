import { useState, useRef, useEffect } from 'react'
import {
  ArrowRight,
  ArrowUpRight,
  CalendarDays,
  ChevronRight,
  CheckCircle2,
  FileText,
  CircleMinus,
  Clock3,
  CircleHelp,
  Download,
  ShieldCheck,
  Search,
  ListFilter,
  X,
  CircleAlert,
  Copy,
  Check,
  NotebookText,
} from 'lucide-react'
import { cases, type Case, nodes, activity, day, at, bins, series } from './records'
import { ButtonLink, Status, Crumb, Empty, csv, href, iconFor, Modal } from './ui'
import './archive.css'
type Node = (typeof nodes)[number]
function Fields({ n, diff = false }: { n: Node; diff?: boolean }) {
  return (
    <section className="extract">
      <div className="bar">
        <span>{n.name}</span>
        <code>{n.id}</code>
      </div>
      <div>
        {Object.entries(n.fields).map(([field, v], i) => (
          <div key={field} className={diff && field === 'workspace' ? 'difference' : ''}>
            <code className="lineNo">{i + 1}</code>
            <code>{field}</code>
            <code>{v}</code>
          </div>
        ))}
      </div>
      <div className="extractFoot">
        <code>{n.time} UTC</code> · {n.by}
      </div>
    </section>
  )
}
function Evidence({ id }: { id: string }) {
  const n = nodes.find((n) => n.id === id) ?? nodes[1]
  const [view, setView] = useState(nodeView(n))
  const ref = useRef<HTMLElement>(null)
  const [copied, setCopy] = useState(false)
  function nodeView(n: Node) {
    return nodes.indexOf(n) < 2 ? 'Compare' : 'Detail'
  }
  useEffect(() => {
    setView(nodeView(n))
    setCopy(false)
  }, [n])
  if (id && !nodes.some((n) => n.id === id))
    return (
      <>
        <h1>Evidence unavailable</h1>
        <Crumb to={href('Evidence')} label="All evidence" />
      </>
    )
  const Icon = iconFor[n.kind]
  return (
    <>
      <div className="pageHeading">
        <div>
          <div className="eyebrow">
            <code>IR-284</code>
            <span />
            Cross-tenant export
          </div>
          <h1>Evidence</h1>
        </div>
        <ButtonLink to={href('Cases', 'IR-284')} sub>
          Open case
        </ButtonLink>
      </div>
      <div className="evidenceGrid">
        <label className="pick jump">
          <FileText size={16} />
          <select
            aria-label="Select evidence record"
            value={n.id}
            onChange={(e) => (location.hash = href('Evidence', e.target.value))}
          >
            {nodes.map((r) => (
              <option key={r.id} value={r.id}>
                {r.id} · {r.name}
              </option>
            ))}
          </select>
        </label>
        <aside className="sheet catalog">
          <div className="bar">
            <h2>Evidence</h2>
            <span className="counter">8</span>
          </div>
          {nodes.map((r) => {
            const Kind = iconFor[r.kind]
            return (
              <a
                key={r.id}
                aria-current={r === n ? 'true' : undefined}
                href={href('Evidence', r.id)}
                onClick={() => {
                  setView(nodeView(r))
                  if (innerWidth < 900)
                    requestAnimationFrame(() => ref.current?.scrollIntoView({ block: 'start' }))
                }}
              >
                <Kind className={r.kind.toLowerCase()} size={17} />
                <span>
                  <b>{r.name}</b>
                  <code>
                    {r.id} · {r.time}
                  </code>
                </span>
                <ChevronRight size={14} />
              </a>
            )
          })}
        </aside>
        <section className="sheet reading" ref={ref}>
          <div className="bar">
            <div className={'kind ' + n.kind.toLowerCase()}>
              <Icon size={17} />
              {n.kind} <code>{n.id}</code>
            </div>
            <button
              className="btn"
              onClick={async () => {
                try {
                  await navigator.clipboard.writeText(n.id)
                  setCopy(true)
                } catch {
                  window.prompt('Copy evidence ID', n.id)
                }
              }}
            >
              {copied ? <Check size={15} /> : <Copy size={15} />}
              {copied ? 'Copied' : 'Copy evidence ID'}
            </button>
          </div>
          <h2>{n.name}</h2>
          <p>{n.text}</p>
          <div className="bar recordBar">
            <div className="seg">
              {['Detail', 'Compare'].map((t) => (
                <button key={t} aria-pressed={view === t} onClick={() => setView(t)}>
                  {t}
                </button>
              ))}
            </div>
            <span className="muted">
              <ShieldCheck size={15} /> Secrets redacted
            </span>
          </div>
          {view === 'Compare' ? (
            <>
              <h3>Object owner and requesting session</h3>
              <div className="exhibits">
                <Fields n={nodes[0]} diff />
                <Fields n={nodes[1]} diff />
              </div>
              <p className="differenceNote">
                <CircleAlert size={16} />{' '}
                <span>
                  Same object, different workspaces.{' '}
                  <a className="link" href={href('Evidence', 'E-023')}>
                    Check the access log <ArrowRight size={14} />
                  </a>
                </span>
              </p>
            </>
          ) : (
            <Fields n={n} />
          )}
          <div className="bar resultLine">
            <div>
              <h3>Verification decision</h3>
              <p>Finding IR-284 is verified. Other routes remain untested.</p>
            </div>
            <Status state="Verified" />
          </div>
          <a href={href('Investigation', n.id)} className="link">
            Locate {n.id} on the map <ArrowUpRight size={15} />
          </a>
        </section>
      </div>
    </>
  )
}
const requirements = ['Hunter evidence', 'Independent check', 'Verifier decision', 'Cleanup']
const conditions = ['Present', 'Pending', 'Missing', 'N/A'] as const
const icons = [CheckCircle2, Clock3, CircleHelp, CircleMinus]
const ledger = cases.map((c) => ({
  c,
  values: [
    0,
    c.state === 'Incomplete' ? 2 : c.state === 'Candidate' ? 1 : 0,
    c.state === 'Candidate' ? 1 : 0,
    c.state === 'Verified' ? (c === cases[0] ? 1 : 0) : 3,
  ],
}))
function Coverage({ id }: { id: string }) {
  const [q, setQ] = useState(''),
    [status, setStatus] = useState(''),
    [cell, pick] = useState<[Case, number] | null>(null)
  const rows = ledger.filter(
    ({ c, values }) =>
      (!status || values.includes(conditions.indexOf(status as (typeof conditions)[number]))) &&
      (!id || c.id === id) &&
      [c.id, c.title, c.owner].join(' ').toLowerCase().includes(q.trim().toLowerCase()),
  )
  const exportRows = () =>
    csv('coverage', [
      ['Case', 'Title', ...requirements],
      ...rows.map(({ c, values }) => [c.id, c.title, ...values.map((v) => conditions[v])]),
    ])
  const required = ledger.flatMap((r) => r.values).filter((v) => v !== 3)
  const state = cell ? ledger.find((r) => r.c === cell[0])!.values[cell[1]] : 0
  const explains = [
    'This check is included in the verification record.',
    'A required step is still pending.',
    'The expected confirmation is absent.',
    'No cleanup was required for this case.',
  ]
  return (
    <>
      <div className="pageHeading">
        <div>
          <div className="eyebrow">
            <NotebookText size={14} />
            Evidence coverage
          </div>
          <h1>Verification coverage</h1>
        </div>
        <button className="btn" disabled={!rows.length} onClick={exportRows}>
          <Download size={16} />
          Export CSV
        </button>
      </div>
      <p className="lead">
        {required.filter((v) => v === 0).length} of {required.length} required checks are present across all
        12 findings. Optional steps are excluded.
      </p>
      <div className="bar ledgerTools">
        <label className="searchbox">
          <Search size={16} />
          <input
            aria-label="Search coverage"
            value={q}
            placeholder="Finding or verifier"
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
        <label className="pick">
          <ListFilter size={15} />
          <select aria-label="Filter records" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All states</option>
            {conditions.map((v) => (
              <option key={v}>{v}</option>
            ))}
          </select>
        </label>
        {id && (
          <a href={href('Coverage')} className="link">
            Clear {id} <X size={14} />
          </a>
        )}
        <span className="muted">{rows.length} of 12 findings</span>
      </div>
      <section className="caseList ledger">
        <table>
          <thead>
            <tr>
              <th>Finding</th>
              {requirements.map((l) => (
                <th key={l}>{l}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map(({ c, values }) => (
              <tr key={c.id}>
                <td>
                  <a href={href('Cases', c.id)}>
                    <code>{c.id}</code>
                    {c.title}
                  </a>
                </td>
                {values.map((v, k) => {
                  const Icon = icons[v]
                  return (
                    <td key={k}>
                      <button className={'requirement req' + v} onClick={() => pick([c, k])}>
                        <span>{requirements[k]} </span>
                        <Icon size={16} />
                        {conditions[v]}
                        <span className="sr"> {c.id}</span>
                      </button>
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
        {!rows.length && (
          <Empty
            clear={() => {
              setQ('')
              setStatus('')
              if (id) location.hash = href('Coverage')
            }}
          />
        )}
      </section>
      <p className="muted fineprint">
        A recorded decision can be incomplete. Coverage measures checks with evidence, not untested routes.
      </p>
      {cell && (
        <Modal close={() => pick(null)} title={requirements[cell[1]]}>
          <div className="cellDetail">
            <code>
              {cell[0].id} · {cell[0].record}
            </code>
            <h2>{cell[0].title}</h2>
            <b>{conditions[state]}</b>
            <p>
              {explains[state]} {cell[0] === cases[0] && cell[1] === 3 ? nodes[6].text : cell[0].note}
            </p>
            <ButtonLink
              to={
                cell[0] === cases[0]
                  ? href('Evidence', ['E-022', 'E-025', 'E-026', 'E-027'][cell[1]])
                  : href('Cases', cell[0].id)
              }
            >
              View {cell[0] === cases[0] ? 'evidence' : 'finding'}
            </ButtonLink>
          </div>
        </Modal>
      )}
    </>
  )
}
function Activity({ id, params }: { id: string; params: URLSearchParams }) {
  const [limit, more] = useState(20)
  const type = params.get('type') || '',
    from = params.get('from') || ''
  const [search, query] = useState('')
  const change = (t: string, f: string, s = '') => {
    if (!s) more(20)
    location.hash = href('Activity', s, '?' + new URLSearchParams({ type: t, from: f }).toString())
  }
  const result = activity.filter(
    (a) =>
      (!type || a.source === type) &&
      (!from || a.bucket === from) &&
      [a.id, a.time, a.title, a.method, a.path, a.payload, String(a.status), a.persona]
        .join(' ')
        .toLowerCase()
        .includes(search.trim().toLowerCase()),
  )
  const item = activity.find((a) => a.id === id)
  if (id && !item)
    return (
      <>
        <h1>Request unavailable</h1>
        <Crumb to={href('Activity')} label="All requests" />
      </>
    )
  return (
    <>
      <div className="pageHeading">
        <div>
          <div className="eyebrow">
            <CalendarDays size={15} />
            {day} · UTC
          </div>
          <h1>Request log</h1>
        </div>
        <button
          className="btn"
          disabled={!result.length}
          onClick={() =>
            csv('activity', [
              ['ID', 'UTC', 'Phase', 'Method', 'Path', 'Payload', 'Status', 'Persona'],
              ...result.map((a) => [a.id, a.time, a.source, a.method, a.path, a.payload, String(a.status), a.persona]),
            ])
          }
        >
          <Download size={16} />
          Export CSV
        </button>
      </div>
      <p className="lead">
        Every request tried from 12:00 to 15:00 UTC, with its payload and response. Verification decisions have a separate{' '}
        <a href={href('Cases')} className="link">
          register
        </a>
        .
      </p>
      <div className="bar ledgerTools">
        <label className="searchbox">
          <Search size={16} />
          <input
            aria-label="Search requests"
            value={search}
            placeholder="Path, payload or ID"
            onChange={(e) => {
              query(e.target.value)
              if (id) change(type, from)
            }}
          />
        </label>
        <label className="pick">
          <select aria-label="Phase" value={type} onChange={(e) => change(e.target.value, from)}>
            <option value="">All phases</option>
            {series.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label className="pick">
          <select aria-label="Time interval" value={from} onChange={(e) => change(type, e.target.value)}>
            <option value="">All intervals</option>
            {bins.map((b) => (
              <option value={b.start} key={b.start}>
                {b.start} – {b.end}
              </option>
            ))}
          </select>
        </label>
        <span className="muted">
          {result.length} of {activity.length} requests
        </span>
      </div>
      <div className="activityLayout">
        <section className="sheet timeline">
          {result.slice(0, limit).map((a) => (
            <button
              key={a.id}
              onClick={() => {
                change(type, from, a.id)
                if (innerWidth < 800)
                  requestAnimationFrame(() =>
                    document.querySelector('.indexDetail')?.scrollIntoView({ block: 'start' }),
                  )
              }}
              aria-pressed={id === a.id}
            >
              <code>{a.time}</code>
              <i className={'s' + series.indexOf(a.source)} />
              <b>{a.title}</b>
              <span>{a.source}</span>
              <code>{a.id}</code>
              <ChevronRight size={15} />
            </button>
          ))}
          {!result.length && (
            <Empty
              clear={() => {
                query('')
                change('', '')
              }}
              label="No matching requests"
            />
          )}
          {limit < result.length && (
            <button className="btn" onClick={() => more(limit + 20)}>
              Show more entries
            </button>
          )}
        </section>
        <div className="sheet indexDetail">
          {item ? (
            <>
              <div className="eyebrow">
                <FileText size={16} />
                {item.source}
              </div>
              <h2>{item.title}</h2>
              <dl>
                <div>
                  <dt>Request ID</dt>
                  <dd>
                    <code>{item.id}</code>
                  </dd>
                </div>
                <div>
                  <dt>Recorded</dt>
                  <dd>
                    <code>{item.time} UTC</code>
                  </dd>
                </div>
                <div>
                  <dt>Phase</dt>
                  <dd>{item.source}</dd>
                </div>
              </dl>
              <pre>{JSON.stringify(item, null, 2)}</pre>
              <button className="link" onClick={() => change(type, from)}>
                Close request <X size={14} />
              </button>
            </>
          ) : (
            <>
              <h2>Request snapshot</h2>
              <p>
                {day} · {at}
              </p>
              {series.map((s, i) => (
                <button key={s} onClick={() => change(type === s ? '' : s, from)} aria-pressed={type === s}>
                  <i className={'s' + i} />
                  {s}
                  <b>
                    {
                      activity.filter(
                        (a) =>
                          a.source === s &&
                          (!from || a.bucket === from) &&
                          [a.id, a.time, a.title]
                            .join(' ')
                            .toLowerCase()
                            .includes(search.trim().toLowerCase()),
                      ).length
                    }
                  </b>
                </button>
              ))}
              <p>Choose a request to read its raw payload and response.</p>
            </>
          )}
        </div>
      </div>
    </>
  )
}
function Report() {
  const included = cases.filter((c) => c.state === 'Verified')
  return (
    <div className="report">
      <div className="pageHeading">
        <div>
          <div className="eyebrow">Demo data · {day}</div>
          <h1>Engagement report</h1>
        </div>
        <button className="btn primary" onClick={() => window.print()}>
          Print report
        </button>
      </div>
      <p className="lead">
        Northstar · {included.length} verified findings from 12 cases. The test window closes at 15:00 UTC.
      </p>
      {included.map((c) => (
        <article key={c.id}>
          <div className="bar">
            <code>
              {c.id} · {c.record}
            </code>
            <Status state={c.state} />
          </div>
          <h2>{c.title}</h2>
          <p>{c.summary}</p>
          <p>{c.note}</p>
          <a className="link" href={href('Cases', c.id)}>
            Read finding <ArrowUpRight size={14} />
          </a>
        </article>
      ))}
      <h2>Limitations</h2>
      <p>
        Two session findings remain incomplete and the logout cleanup has no deletion receipt. Four
        candidates, two incomplete findings and three rejected claims are excluded.
      </p>
      <a href={href('Coverage')} className="link">
        Review verification coverage <ArrowRight size={15} />
      </a>
    </div>
  )
}
export function ArchivePages({ page, id, params }: { page: string; id: string; params: URLSearchParams }) {
  if (page === 'Evidence') return <Evidence id={id} />
  if (page === 'Activity') return <Activity id={id} params={params} />
  if (page === 'Coverage') return <Coverage id={id} />
  return <Report />
}
