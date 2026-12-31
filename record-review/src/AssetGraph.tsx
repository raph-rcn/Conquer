import { useRef, useState, type CSSProperties } from 'react'
import {
  Archive,
  ArrowUp,
  ArrowUpRight,
  Bell,
  BookOpenText,
  Boxes,
  ChevronRight,
  CircleDollarSign,
  CreditCard,
  FileClock,
  FilePenLine,
  FileSignature,
  FileText,
  FolderOpen,
  Landmark,
  List,
  ListFilter,
  Mail,
  MailCheck,
  Orbit,
  ReceiptText,
  Search,
  Wallet,
  X,
  type LucideIcon,
} from 'lucide-react'
import { cases, day } from './records'
import { ButtonLink, Empty, href, Status } from './ui'
import './asset-graph.css'

// Fictional labels for the offline archive. Navigation still uses the local record links.
export const endpointLabels: Record<string, [string, LucideIcon]> = {
  'ST-2048': ['/statements/monthly', FileText],
  'ST-885': ['/statements/locale', BookOpenText],
  'DN-504': ['/statements/dispatch', FileSignature],
  'IN-771': ['/billing/preview', ReceiptText],
  'FE-069': ['/billing/fees', CircleDollarSign],
  'IN-516': ['/billing/invoices', ReceiptText],
  'RF-308': ['/notices/refund', Mail],
  'DL-418': ['/notices/delivery', MailCheck],
  'RC-612': ['/payments/receipt', CreditCard],
  'BL-743': ['/payments/balance', Wallet],
  'AR-186': ['/archive/batches', FileClock],
  'DR-289': ['/archive/drafts', FilePenLine],
}
const collections = [
  { area: 'Statements', icon: BookOpenText },
  { area: 'Billing', icon: ReceiptText },
  { area: 'Retention', icon: Archive },
  { area: 'Payments', icon: Landmark },
  { area: 'Notifications', icon: Bell },
]
// Centers in bubble diameters from the middle of the canvas (wide x/y, narrow x/y).
// Stable positions keep the same clusters together when the search changes.
const centers: Record<string, [number, number, number, number]> = {
  'ST-2048': [-2.38, -1.02, -1.19, -2.46],
  'ST-885': [-1.32, -1.28, -0.11, -2.65],
  'DN-504': [-1.61, -0.24, -0.47, -1.62],
  'IN-771': [1.43, -1.37, 0.64, 0.02],
  'FE-069': [2.39, -0.87, 1.22, 0.92],
  'IN-516': [1.44, -0.28, 0.14, 0.98],
  'AR-186': [-2.37, 0.87, -1.13, -0.36],
  'DR-289': [-1.38, 1.28, -1.22, 0.7],
  'RC-612': [-0.15, -0.52, 1.2, -2.36],
  'BL-743': [0.15, 0.52, 1.08, -1.28],
  'RF-308': [1.38, 1.28, -0.53, 2.25],
  'DL-418': [2.37, 0.87, 0.53, 2.53],
}

const archive = collections.map((group) => {
  const items = cases.filter((c) => c.area === group.area)
  return { ...group, items, total: items.length }
})
const tally = (n: number, noun: string) => n + ' ' + noun + (n === 1 ? '' : 's')
const link = (id: string) => href('Asset Graph', id)
export function AssetGraph({ id }: { id: string }) {
  const [list, setList] = useState(false)
  const [highlight, setHighlight] = useState('')
  const [filter, setFilter] = useState('')
  const [search, setSearch] = useState('')
  const detail = useRef<HTMLElement>(null)
  const canvas = useRef<HTMLElement>(null)
  const q = search.trim().toLowerCase()
  const shown = archive
    .filter((g) => !filter || g.area === filter)
    .map((g) => ({
      ...g,
      items: g.items.filter((c) =>
        [c.record, c.id, c.area, c.title, c.owner, c.state, endpointLabels[c.record][0]].some((value) =>
          value.toLowerCase().includes(q),
        ),
      ),
    }))
    .filter((g) => g.items.length)
  const matching = shown.flatMap((g) => g.items)
  const single = shown.length === 1
  const root = id === 'archive'
  const requested = matching.find((c) => c.record === id)
  const selectedGroup = shown.find((g) => g.area === id)
  const selected = root || selectedGroup ? undefined : (requested ?? matching[0])
  const group = selectedGroup ?? shown.find((g) => g.area === selected?.area)
  const GroupIcon = group?.icon ?? Archive
  const hasSelection = (key: string) => key === (selected?.record ?? group?.area ?? 'archive')
  const goToPanel = () => {
    if (window.innerWidth <= 980)
      requestAnimationFrame(() => {
        detail.current?.focus({ preventScroll: true })
        detail.current?.scrollIntoView({ block: 'nearest' })
      })
  }
  const jumpBack = () => {
    const target = canvas.current?.querySelector<HTMLElement>('[aria-current=true]') ?? canvas.current
    target?.focus({ preventScroll: true })
    target?.scrollIntoView({ block: 'center' })
  }
  function reset() {
    setSearch('')
    setFilter('')
  }
  const graph = (
    <>
      <div
        className={single ? 'ag-plot ag-single' : 'ag-plot'}
        role="group"
        aria-label="Archive endpoints grouped by path prefix"
      >
        {shown.map((g) => (
          <div
            className={'ag-cluster' + (g.area === (highlight || selectedGroup?.area) ? ' ag-active' : '')}
            key={g.area}
            data-area={g.area}
            role="group"
            aria-label={g.area}
          >
            {g.items.map((c) => {
              const [label] = endpointLabels[c.record]
              const split = label.lastIndexOf('/')
              const [x, y, mx, my] = centers[c.record]
              return (
                <a
                  key={c.record}
                  className="ag-doc"
                  style={{ '--x': x, '--y': y, '--mx': mx, '--my': my } as CSSProperties}
                  href={link(c.record)}
                  aria-current={selected === c || undefined}
                  aria-label={label}
                  title={label + ' · ' + c.record}
                  onClick={goToPanel}
                >
                  <g.icon size={18} />
                  <code>
                    <i>{label.slice(0, split)}</i>
                    {label.slice(split)}
                  </code>
                </a>
              )
            })}
          </div>
        ))}
      </div>
      <div className="ag-legend" role="group" aria-label="Collection legend">
        <strong>Legend</strong>
        {shown.map((g) => (
          <a
            key={g.area}
            data-area={g.area}
            className="ag-group"
            href={link(g.area)}
            aria-current={selectedGroup === g || undefined}
            onMouseEnter={() => setHighlight(g.area)}
            onMouseLeave={() => setHighlight('')}
            onFocus={() => setHighlight(g.area)}
            onBlur={() => setHighlight('')}
            onClick={goToPanel}
          >
            <g.icon size={14} />
            {g.area}
            <span className="sr">, {tally(g.items.length, 'endpoint')}</span>
          </a>
        ))}
      </div>
    </>
  )
  const rows = (
    <div className="ag-list" role="list" aria-label="Endpoints by collection">
      {shown.map((g) => (
        <div key={g.area} data-area={g.area} role="listitem">
          <a
            className="ag-listHead"
            href={link(g.area)}
            aria-current={hasSelection(g.area) || undefined}
            onClick={goToPanel}
          >
            <g.icon size={16} />
            {g.area}
            <span>{g.items.length}</span>
          </a>
          {g.items.map((c) => (
            <a
              className="ag-row"
              key={c.record}
              href={link(c.record)}
              aria-current={selected === c || undefined}
              onClick={goToPanel}
            >
              <code>{endpointLabels[c.record][0]}</code>
              <span>{c.owner}</span>
              <Status state={c.state} />
              <ChevronRight size={14} />
            </a>
          ))}
        </div>
      ))}
    </div>
  )
  const related = (group?.items ?? []).filter((c) => c !== selected)
  const details = (
    <aside
      ref={detail}
      className="ag-info"
      data-area={group?.area}
      tabIndex={-1}
      aria-label="Endpoint details"
      aria-live="polite"
    >
      <div className="ag-about">
        <div className="ag-kicker">
          <GroupIcon size={17} />
          {selected ? (
            <a href={link(selected.area)}>
              {selected.area}
              <ArrowUpRight size={13} />
            </a>
          ) : group ? (
            'Collection'
          ) : (
            'Archive'
          )}
          {selected && <code>{selected.record}</code>}
        </div>
        <h2>
          {selected ? (
            <code>{endpointLabels[selected.record][0]}</code>
          ) : (
            (group?.area ?? 'Northstar Payments')
          )}
        </h2>
        {selected ? (
          <p>{selected.summary}</p>
        ) : group ? (
          <p>
            {group.items.length === group.total
              ? tally(group.total, 'endpoint')
              : group.items.length + ' of ' + group.total + ' endpoints'}
            {' · '}
            {tally(new Set(group.items.map((c) => c.owner)).size, 'reviewer')}
          </p>
        ) : (
          <p>
            {tally(matching.length, 'endpoint')} across {tally(shown.length, 'collection')}. Each demo
            endpoint is linked to its review case.
          </p>
        )}
        {selected && (
          <dl>
            <div>
              <dt>Linked case</dt>
              <dd>
                <a className="link" href={href('Cases', selected.id)}>
                  <code>{selected.id}</code>
                  <ArrowUpRight size={13} />
                </a>
              </dd>
            </div>
            <div>
              <dt>Case status</dt>
              <dd>
                <Status state={selected.state} />
              </dd>
            </div>
            <div>
              <dt>Reviewer</dt>
              <dd>{selected.owner}</dd>
            </div>
            <div>
              <dt>Review time</dt>
              <dd>
                <code>{selected.time} UTC</code>
              </dd>
            </div>
          </dl>
        )}
      </div>
      <div className="ag-related">
        {group ? (
          <>
            <h3>{selected ? 'Also in ' + group.area : 'Endpoints in ' + group.area}</h3>
            {related.length === 0 && <p>No other matches in this collection.</p>}
            {related.map((c) => {
              const [name, Icon] = endpointLabels[c.record]
              return (
                <a
                  className={'ag-relatedLink' + (selected ? '' : ' ag-fullRow')}
                  key={c.record}
                  href={link(c.record)}
                >
                  <Icon size={16} />
                  <code>{name}</code>
                  <ChevronRight size={14} />
                  {!selected && (
                    <div>
                      <Status state={c.state} />
                      <span>{c.owner}</span>
                    </div>
                  )}
                </a>
              )
            })}
          </>
        ) : (
          <>
            <h3>Collections</h3>
            {shown.map((g) => (
              <a className="ag-relatedLink" key={g.area} data-area={g.area} href={link(g.area)}>
                <g.icon size={17} />
                <span>{g.area}</span>
                <b>{g.items.length}</b>
                <ChevronRight size={14} />
              </a>
            ))}
          </>
        )}
        <div className="ag-bottom">
          {selected ? (
            <ButtonLink to={href('Cases', selected.id)}>Open case</ButtonLink>
          ) : group ? (
            <a className="btn" href={link('archive')} onClick={reset}>
              <Boxes size={15} />
              View archive
            </a>
          ) : (
            <ButtonLink to={href('Cases')}>View cases</ButtonLink>
          )}
          <button className="link ag-back" onClick={jumpBack}>
            <ArrowUp size={14} />
            Back to {list ? 'list' : 'graph'}
          </button>
        </div>
      </div>
    </aside>
  )

  return (
    <div className="ag-page">
      <div className="pageHeading">
        <div>
          <div className="eyebrow">
            <FolderOpen size={14} />
            Document archive <span />
            {day}
          </div>
          <h1>Asset Graph</h1>
        </div>
        <div className="ag-filters">
          <div className="searchbox ag-search">
            <Search size={16} />
            <input
              aria-label="Search endpoints"
              placeholder="Search endpoints"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Escape') setSearch('')
              }}
            />
            {search && (
              <button aria-label="Clear search" onClick={() => setSearch('')}>
                <X size={15} />
              </button>
            )}
          </div>
          <label className="pick">
            <ListFilter size={16} />
            <select
              aria-label="Filter by collection"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            >
              <option value="">All collections</option>
              {archive.map((g) => (
                <option key={g.area}>{g.area}</option>
              ))}
            </select>
          </label>
        </div>
      </div>
      <div className={'ag-layout' + (!matching.length ? ' ag-empty' : '')}>
        <section ref={canvas} tabIndex={-1} aria-label="Asset explorer" className="ag-stage">
          <div className="ag-tools">
            <div className="seg">
              <button aria-pressed={!list} onClick={() => setList(false)}>
                <Orbit size={16} />
                Graph
              </button>
              <button aria-pressed={list} onClick={() => setList(true)}>
                <List size={16} />
                List
              </button>
            </div>
            <div className="ag-count" role="status">
              {(q || filter) && (
                <button className="link" onClick={reset}>
                  Reset
                </button>
              )}
              <span>{tally(matching.length, 'endpoint')}</span>
              <i className="separator" />
              {matching.length ? (
                <a
                  className="ag-summary"
                  href={link('archive')}
                  aria-current={root || undefined}
                  onClick={goToPanel}
                  title="View collection summary"
                >
                  {tally(shown.length, 'collection')}
                  <ArrowUpRight size={13} />
                </a>
              ) : (
                <span>0 collections</span>
              )}
            </div>
          </div>
          {!matching.length ? <Empty clear={reset} /> : list ? rows : graph}
        </section>
        {!!matching.length && details}
      </div>
    </div>
  )
}
