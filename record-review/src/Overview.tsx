import { useState, useMemo } from 'react'
import {
  flexRender,
  getCoreRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
  type SortingState,
} from '@tanstack/react-table'
import {
  ArrowUpRight,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  ArrowRight,
  ChevronRight,
  Clock3,
  FileText,
  CircleCheck,
  Archive,
  Search,
  Filter,
  Table2,
} from 'lucide-react'
import { Modal, href, Status, ButtonLink, Crumb, Empty, symbols } from './ui'
import { day, bins, series, sum, cases, counts, states, nodes, type Case } from './records'
function Plot() {
  const [idx, select] = useState(18),
    [solo, setSolo] = useState(-1)
  const [table, showTable] = useState(false)
  const b = bins[idx]
  const value = solo === -1 ? b.n : b.values[solo]
  const max = solo === -1 ? 24 : Math.max(...bins.map((d) => d.values[solo]))
  return (
    <section className="plot">
      <div className="bar plotHeader">
        <h2>Swarm activity</h2>
        <a href={href('Activity')} className="link">
          View activity <ArrowUpRight size={15} />
        </a>
      </div>
      <div className="plotIntro">
        <strong>{sum}</strong>
        <span>requests tried</span>
        <span className="separator" />
        12:00 – 15:00 UTC
      </div>
      <div className="bars" role="group" aria-label="Requests tried in five minute intervals">
        <div className="ticks">
          {[max, Math.floor((max * 2) / 3), Math.floor(max / 3), 0].map((n) => (
            <span key={n}>{n}</span>
          ))}
        </div>
        {bins.map((d, i) => (
          <a
            key={d.start}
            href={href('Activity', '', '?from=' + d.start + (solo < 0 ? '' : '&type=' + series[solo]))}
            aria-label={
              d.start +
              ' UTC, ' +
              d.n +
              ' requests, ' +
              d.values.map((n, j) => n + ' ' + series[j]).join(', ')
            }
            className={'bin ' + (idx === i ? 'current' : '')}
            onMouseEnter={() => select(i)}
            onFocus={() => select(i)}
            onKeyDown={(e) => {
              if (['ArrowRight', 'ArrowLeft'].includes(e.key)) {
                e.preventDefault()
                const dest =
                  e.key === 'ArrowRight'
                    ? e.currentTarget.nextElementSibling
                    : e.currentTarget.previousElementSibling
                if (dest instanceof HTMLAnchorElement) dest.focus()
              }
            }}
            tabIndex={i === idx ? 0 : -1}
          >
            {d.values.map((v, k) => (
              <i
                className={'series s' + k}
                key={k}
                style={{ height: (solo === -1 || k === solo ? (v / max) * 100 : 0) + '%' }}
              />
            ))}
            {i % 6 === 0 && <code className="tick">{d.start}</code>}
          </a>
        ))}
        <div
          className="annotation"
          style={{ left: 'clamp(61px,' + ((idx + 0.5) / bins.length) * 100 + '%,100% - 61px)' }}
        >
          <code>{b.start}</code> · {value} {value === 1 ? 'request' : 'requests'}
        </div>
      </div>
      {table && (
        <Modal close={() => showTable(false)} title="Five-minute intervals">
          <p className="muted fineprint">All phases · Choose a start time to open its requests.</p>
          <table className="intervals">
            <thead>
              <tr>
                {['UTC', ...series, 'Total'].map((label) => (
                  <th key={label}>{label}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {bins.map((item) => (
                <tr key={item.start}>
                  <td>
                    <a className="link" href={href('Activity', '', '?from=' + item.start)}>
                      {item.start}
                    </a>
                  </td>
                  {item.values.map((val, i) => (
                    <td key={i}>{val}</td>
                  ))}
                  <td>{item.n}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Modal>
      )}
      <div className="legend">
        {series.map((s, k) => (
          <button
            key={s}
            onClick={() => setSolo(solo === k ? -1 : k)}
            aria-pressed={solo === k}
            className={solo >= 0 && solo !== k ? 'dimmed' : ''}
          >
            <i className={'s' + k} />
            {s}
          </button>
        ))}
        <button className="chartTable" aria-label="5 min intervals table" onClick={() => showTable(true)}>
          <Table2 size={15} />
          <span>5 min intervals</span>
        </button>
      </div>
    </section>
  )
}
function Summary() {
  return (
    <section className="summary">
      <div className="bar">
        <h2>Finding status</h2>
        <span className="muted">{cases.length} total</span>
      </div>
      <div className="stripe" aria-hidden>
        {states.map((s) => (
          <i key={s} className={s.toLowerCase()} style={{ flex: counts(s) }} />
        ))}
      </div>
      {states.map((s) => {
        const Icon = symbols[s]
        return (
          <a key={s} href={href('Cases', '', '?state=' + s)}>
            <Icon className={s.toLowerCase()} size={17} />
            {s}
            <b>{counts(s)}</b>
            <ChevronRight size={14} />
          </a>
        )
      })}
    </section>
  )
}
export function Overview() {
  return (
    <>
      <div className="intro">
        <div>
          <div className="eyebrow">
            <Archive size={14} />
            Engagement review <span /> {day}
          </div>
          <h1>Northstar</h1>
          <p className="lead">Bob read Alice’s private export. Two session checks still need independent confirmation.</p>
        </div>
        <ButtonLink to={href('Investigation', 'E-026')}>Trace the proof</ButtonLink>
      </div>
      <div className="analytics">
        <Plot />
        <Summary />
      </div>
      <CaseTable preview />
    </>
  )
}
export function CaseTable({ preview = false, initial = '' }: { preview?: boolean; initial?: string }) {
  const [filter, change] = useState(initial),
    [search, query] = useState(''),
    [sorting, sort] = useState<SortingState>([{ id: 'time', desc: true }])
  const data = useMemo(
    () =>
      cases.filter(
        (c) =>
          (!filter || c.state === filter) &&
          [c.id, c.title, c.owner, c.area, c.record]
            .join(' ')
            .toLowerCase()
            .includes(search.trim().toLowerCase()),
      ),
    [filter, search],
  )
  const columns = useMemo<ColumnDef<Case>[]>(
    () => [
      { accessorKey: 'id', header: 'ID', cell: ({ row }) => <code>{row.original.id}</code> },
      {
        accessorKey: 'title',
        header: 'Finding',
        cell: ({ row }) => <a href={href('Cases', row.original.id)}>{row.original.title}</a>,
      },
      {
        accessorKey: 'state',
        header: 'Status',
        cell: ({ row }) => <Status state={row.original.state} />,
      },
      { accessorKey: 'area', header: 'Class' },
      { accessorKey: 'owner', header: 'Verifier' },
      { accessorKey: 'time', header: 'Time (UTC)', cell: ({ row }) => <code>{row.original.time}</code> },
      { id: 'open', header: '', cell: () => <ChevronRight size={16} /> },
    ],
    [],
  )
  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    state: { sorting },
    onSortingChange: sort,
  })
  return (
    <section className="caseList">
      <div className="bar caseHead">
        <h2>
          {preview ? 'Recent findings' : 'Finding register'}
          <span
            className="counter"
            title={preview && data.length > 6 ? 'Showing 6 of ' + data.length + ' findings' : undefined}
          >
            {preview && data.length > 6 && <span className="sr">Showing 6 of </span>}
            {data.length}
          </span>
        </h2>
        <div className="filters">
          {!preview && (
            <label className="searchbox">
              <Search size={16} />
              <input
                aria-label="Filter findings"
                placeholder="Search findings"
                value={search}
                onChange={(e) => query(e.target.value)}
              />
            </label>
          )}
          <label className="pick">
            <Filter size={14} />
            <select aria-label="Filter status" value={filter} onChange={(e) => change(e.target.value)}>
              <option value="">All statuses</option>
              {states.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          {preview && (
            <a href={href('Cases', '', filter ? '?state=' + filter : '')} className="link">
              All findings <ArrowRight size={15} />
            </a>
          )}
        </div>
      </div>
      <table className="caseTable">
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((h) => (
                <th
                  key={h.id}
                  aria-sort={
                    h.column.getIsSorted() === 'desc'
                      ? 'descending'
                      : h.column.getIsSorted() === 'asc'
                        ? 'ascending'
                        : undefined
                  }
                >
                  {h.column.getCanSort() ? (
                    <button onClick={h.column.getToggleSortingHandler()}>
                      {flexRender(h.column.columnDef.header, h.getContext())}
                      {h.column.getIsSorted() === 'desc' ? (
                        <ArrowDown size={13} />
                      ) : h.column.getIsSorted() === 'asc' ? (
                        <ArrowUp size={13} />
                      ) : (
                        <ArrowUpDown className="unSorted" size={12} />
                      )}
                    </button>
                  ) : (
                    <span className="sr">Open</span>
                  )}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {table
            .getRowModel()
            .rows.slice(0, preview ? 6 : undefined)
            .map((r) => (
              <tr
                key={r.id}
                onClick={(e) => {
                  if (!(e.target as Element).closest('a')) location.hash = href('Cases', r.original.id)
                }}
              >
                {r.getVisibleCells().map((c) => (
                  <td key={c.id}>{flexRender(c.column.columnDef.cell, c.getContext())}</td>
                ))}
              </tr>
            ))}
        </tbody>
      </table>
      {!data.length && (
        <Empty
          clear={() => {
            change('')
            query('')
          }}
        />
      )}
    </section>
  )
}
function Proof() {
  return (
    <section className="proof">
      <div className="bar">
        <h2>Protected effect evidence</h2>
        <a href={href('Evidence', 'E-022')} className="link">
          Compare exchanges <ArrowUpRight size={15} />
        </a>
      </div>
      <div className="comparison">
        {nodes.slice(0, 2).map((n, i) => (
          <a key={n.id} href={href('Evidence', n.id)}>
            <div className="bar">
              <span>
                <FileText size={16} />
                {n.name}
              </span>
              <code>{n.id}</code>
            </div>
            <span>{i === 0 ? 'Owner workspace' : 'Requesting workspace'}</span>
            <strong>{n.fields.workspace}</strong>
            <code>
              {n.fields.object} · {n.time} UTC
            </code>
          </a>
        ))}
      </div>
      <p className="explain">
        <CircleCheck size={17} />
        <span>
          The access log confirms one peer request on the export route{' '}
          <a className="link" href={href('Evidence', 'E-023')}>
            E-023
          </a>
          .
        </span>
      </p>
    </section>
  )
}
export function Dossier({ id }: { id: string }) {
  const c = cases.find((v) => v.id === id)
  if (!c)
    return (
      <>
        <h1>Finding unavailable</h1>
        <Crumb to={href('Cases')} label="All findings" />
      </>
    )
  const first = c === cases[0]
  return (
    <div className="dossier">
      <Crumb to={href('Cases')} label="Cases" />
      <div className="docket">
        <code>{c.id}</code>
        <Status state={c.state} />
        <span>
          <Clock3 size={14} />
          {day} · {c.time} UTC
        </span>
      </div>
      <h1>{c.title}</h1>
      <p className="lead">{c.summary}</p>
      <div className="document">
        <article>
          {first ? (
            <Proof />
          ) : (
            <section className="proof">
              <h2>Verification record</h2>
              <p>{c.note}</p>
              <pre>
                {[
                  'case       ' + c.id,
                  'record     ' + c.record,
                  'verifier   ' + c.owner,
                  'decision   ' + c.state,
                  'time       ' + c.time + ' UTC',
                ].join('\n')}
              </pre>
            </section>
          )}
          {first && (
            <>
              <h2>What the verifier checked</h2>
              {nodes.slice(3, 5).map((n) => (
                <a key={n.id} className="checkRow" href={href('Evidence', n.id)}>
                  <CircleCheck size={17} />
                  <div>
                    <b>{n.name}</b>
                    <p>{n.text}</p>
                  </div>
                  <code>{n.id}</code>
                  <ChevronRight size={15} />
                </a>
              ))}
              <h2>Remediation and cleanup</h2>
              <p>
                Enforce an owner check in the export handler. The remediation ticket was queued at 14:46 UTC.
                This read finding created no persistent state.
              </p>
            </>
          )}
          <h2>Report gate</h2>
          <p>
            {c.state === 'Verified'
              ? 'Included in the report. The conclusion applies only to ' + c.record + '.'
              : c.state === 'Rejected'
                ? 'Excluded. The verification controls did not support the claim.'
                : c.state === 'Incomplete'
                  ? 'Excluded. A required confirmation is missing.'
                  : 'Excluded until the independent verifier records a decision.'}
          </p>
        </article>
        <aside className="marginNote">
          <h2>Finding details</h2>
          <dl>
            {[
              ['Verifier', c.owner],
              ['Class', c.area],
              ['Evidence', c.record],
              ['Report', c.state === 'Verified' ? 'Included' : 'Excluded'],
            ].map(([l, v]) => (
              <div key={l}>
                <dt>{l}</dt>
                <dd>{l === 'Evidence' ? <code>{v}</code> : v}</dd>
              </div>
            ))}
          </dl>
          {first && (
            <>
              <ButtonLink to={href('Investigation', 'E-026', '?view=map')} sub>
                View evidence map
              </ButtonLink>
              <h3>Decision history</h3>
              <div className="history">
                {[nodes[3], nodes[5], nodes[6], nodes[7]].map((n, i) => (
                  <a key={n.id} href={href('Evidence', n.id)}>
                    <code>{n.time}</code>
                    {['Candidate recorded', 'Effect verified', 'Remediation queued', 'Scope noted'][i]}
                  </a>
                ))}
              </div>
            </>
          )}
          {!first && (
            <ButtonLink to={href('Coverage', c.id)} sub>
              Review coverage
            </ButtonLink>
          )}
        </aside>
      </div>
    </div>
  )
}
