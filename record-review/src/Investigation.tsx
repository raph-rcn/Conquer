import { useState, useRef, useEffect } from 'react'
import {
  ArrowUpRight,
  ArrowRight,
  ChevronRight,
  Workflow,
  List,
  Search,
  Minus,
  Plus,
  Link2,
  Focus,
} from 'lucide-react'
import { ButtonLink, href, iconFor, Status, Empty } from './ui'
import { nodes, links } from './records'
export function Investigation({ id, params }: { id: string; params: URLSearchParams }) {
  const [list, switchView] = useState(
    params.get('view') === 'list' || (params.get('view') !== 'map' && window.innerWidth < 650),
  )
  const [zoom, scale] = useState(1),
    [q, setQ] = useState(''),
    [focused, focus] = useState(false)
  const view = params.get('view')
  useEffect(() => {
    if (view) switchView(view === 'list')
  }, [view])
  const edge = links.find((e) => e.id === id)
  const node = nodes.find((n) => n.id === id) ?? edge?.b ?? nodes[5]
  const Icon = edge ? Link2 : iconFor[node.kind]
  const inspector = useRef<HTMLElement>(null)
  const near = links.filter((e) => (edge ? edge === e : e.a === node || e.b === node))
  const match = (s: string) => s.toLowerCase().includes(q.trim().toLowerCase())
  const shown = nodes.filter(
    (n) =>
      (!focused || near.some((e) => e.a === n || e.b === n)) &&
      match([n.name, n.id, n.kind, n.by].join(' ')),
  )
  const edges = links.filter((e) => shown.includes(e.a) && shown.includes(e.b))
  const selectedVisible = edge ? edges.includes(edge) : shown.includes(node)
  if (id && !edge && !nodes.some((n) => n.id === id))
    return (
      <>
        <h1>Path unavailable</h1>
        <ButtonLink to={href('Investigation')}>Return to map</ButtonLink>
      </>
    )
  const nav = (s: string) => href('Investigation', s, '?view=' + (list ? 'list' : 'map'))
  const select = (s: string) => {
    if (!shown.some((n) => n.id === s) && !edges.some((e) => e.id === s)) {
      setQ('')
      focus(false)
    }
    if (innerWidth < 980)
      requestAnimationFrame(() => {
        inspector.current?.focus({ preventScroll: true })
        inspector.current?.scrollIntoView({ block: 'start' })
      })
  }
  function reset() {
    setQ('')
    focus(false)
    scale(1)
  }
  const toggle = (val: boolean) => {
    switchView(val)
    history.replaceState(
      null,
      '',
      href('Investigation', edge?.id ?? node.id, '?view=' + (val ? 'list' : 'map')),
    )
  }
  const map = (
    <div className="mapscroll" tabIndex={0} role="region" aria-label="Attack path diagram">
      <div className="map" style={{ width: zoom * 100 + '%', height: zoom * 100 + '%' }}>
        {['Entry', 'Access', 'Proof', 'Remediation'].map((l, i) => (
          <div className="mapLabel" key={l} style={{ left: [13, 38, 63, 87][i] + '%' }}>
            {l}
          </div>
        ))}
        <svg viewBox="0 0 1000 500" preserveAspectRatio="none" aria-hidden="true">
          {edges.map((e) => {
            const a = e.a.x * 10,
              b = e.b.x * 10,
              y = e.a.y * 5,
              v = e.b.y * 5
            return (
              <path
                className={near.includes(e) ? 'connected' : ''}
                key={e.id}
                d={
                  'M' +
                  a +
                  ' ' +
                  y +
                  ' C' +
                  (a + b) / 2 +
                  ' ' +
                  y +
                  ' ' +
                  (a + b) / 2 +
                  ' ' +
                  v +
                  ' ' +
                  b +
                  ' ' +
                  v
                }
                vectorEffect="non-scaling-stroke"
              />
            )
          })}
        </svg>
        {edges.map((e) => (
          <a
            href={nav(e.id)}
            onClick={() => select(e.id)}
            key={e.id}
            className={'joint ' + (near.includes(e) ? 'connected' : '')}
            title={e.label}
            aria-label={e.a.name + ' to ' + e.b.name + ' · ' + e.label}
            aria-current={edge === e ? 'true' : undefined}
            style={{ left: (e.a.x + e.b.x) / 2 + '%', top: (e.a.y + e.b.y) / 2 + '%' }}
          >
            <ChevronRight size={14} />
          </a>
        ))}
        {shown.map((n) => {
          const Symbol = iconFor[n.kind]
          return (
            <a
              className={'vertex ' + n.kind.toLowerCase()}
              key={n.id}
              style={{ left: n.x + '%', top: n.y + '%' }}
              aria-current={!edge && n === node ? 'true' : undefined}
              href={nav(n.id)}
              onClick={() => select(n.id)}
            >
              <span>
                <Symbol size={23} />
              </span>
              <strong>
                {n.name} <code>{n.id}</code>
              </strong>
            </a>
          )
        })}
      </div>
    </div>
  )
  const rows = (
    <div className="recordRows">
      {shown.map((n) => {
        const Sym = iconFor[n.kind]
        return (
          <div key={n.id}>
            <a
              className={'recordRow ' + n.kind.toLowerCase()}
              aria-current={!edge && n === node ? 'true' : undefined}
              href={nav(n.id)}
              onClick={() => select(n.id)}
            >
              <Sym size={18} />
              <code>{n.id}</code>
              <b>{n.name}</b>
              <span>{n.by}</span>
              <code>{n.time}</code>
            </a>
            {edges
              .filter((e) => e.a === n)
              .map((e) => (
                <a
                  key={e.id}
                  className="rel"
                  aria-current={edge === e ? 'true' : undefined}
                  href={nav(e.id)}
                  onClick={() => select(e.id)}
                >
                  <ArrowRight size={14} />
                  {e.label} · {e.b.name}
                </a>
              ))}
          </div>
        )
      })}
    </div>
  )
  return (
    <>
      <div className="pageHeading">
        <div>
          <div className="eyebrow">
            <code>IR-284</code> <span /> Attack path
          </div>
          <h1>Attack paths</h1>
        </div>
        <ButtonLink to={href('Cases', 'IR-284')} sub>
          Open finding
        </ButtonLink>
      </div>
      <p className="lead">Paths connect observed requests to a verified effect. Select a step to inspect its evidence.</p>
      <div className="workspace">
        <section className="canvas">
          <div className="bar mapTools">
            <div className="seg">
              <button onClick={() => toggle(false)} aria-pressed={!list}>
                <Workflow size={15} />
                Map
              </button>
              <button onClick={() => toggle(true)} aria-pressed={list}>
                <List size={16} />
                List
              </button>
            </div>
            <div className="filters">
              <label className="searchbox">
                <Search size={16} />
                <input
                  aria-label="Find evidence"
                  value={q}
                  placeholder="Find evidence"
                  onChange={(e) => setQ(e.target.value)}
                />
              </label>
              <button
                className="btn focusbtn"
                title="Only direct relationships"
                onClick={() => focus(!focused)}
                aria-pressed={focused}
                aria-label="Focus on direct relationships"
              >
                <Focus size={16} />
                <span>Focus</span>
              </button>
            </div>
          </div>
          {shown.length === 0 ? <Empty clear={reset} /> : list ? rows : map}
          <div className="bar mapFoot">
            <span>
              {shown.length} of 8 path steps · {edges.length} links
            </span>
            {(focused || q) && (
              <button onClick={reset} className="link">
                Show all
              </button>
            )}
            {!list && (
              <div className="zoom">
                <button aria-label="Zoom out" disabled={zoom <= 1} onClick={() => scale(zoom - 0.25)}>
                  <Minus size={16} />
                </button>
                <button aria-label={zoom * 100 + '% · Reset zoom'} onClick={() => scale(1)}>
                  {zoom * 100}%
                </button>
                <button aria-label="Zoom in" disabled={zoom >= 1.75} onClick={() => scale(zoom + 0.25)}>
                  <Plus size={16} />
                </button>
              </div>
            )}
          </div>
        </section>
        <aside
          className="inspector"
          ref={inspector}
          tabIndex={-1}
          aria-label="Selected path step"
          aria-live="polite"
        >
          {!selectedVisible ? (
            <>
              <h2>Selection outside filter</h2>
              <p>Select visible evidence or clear the filters to see the previous selection.</p>
              <button className="btn" onClick={reset}>
                Clear filters
              </button>
            </>
          ) : (
            <>
              <div className={'kind ' + (edge ? '' : node.kind.toLowerCase())}>
                <Icon size={17} />
                {edge ? 'Relationship' : node.kind}
                <code>{edge?.id ?? node.id}</code>
              </div>
              <h2>{edge?.label ?? node.name}</h2>
              {!edge && node === nodes[5] && <Status state="Verified" />}
              <p>{edge?.text ?? node.text}</p>
              {!edge && (
                <dl>
                  {[
                    ['Recorded', node.time + ' UTC'],
                    ['Recorded by', node.by],
                    ['Finding', 'IR-284'],
                  ].map(([l, v]) => (
                    <div key={l}>
                      <dt>{l}</dt>
                      <dd>{l === 'Recorded by' ? v : <code>{v}</code>}</dd>
                    </div>
                  ))}
                </dl>
              )}
              <h3>{edge ? 'Derived from two path steps' : 'Direct relationships'}</h3>
              <div className="related">
                {edge
                  ? [edge.a, edge.b].map((n, i) => (
                      <div className="endpoint" key={n.id}>
                        <div>
                          {i ? 'To' : 'From'} · <code>{n.id}</code>
                        </div>
                        <b>{n.name}</b>
                        <div>
                          {n.by} · <code>{n.time} UTC</code>
                        </div>
                        <a className="link" href={href('Evidence', n.id)}>
                          Inspect evidence <ArrowUpRight size={15} />
                        </a>
                      </div>
                    ))
                  : near.map((e) => (
                      <a key={e.id} href={nav(e.id)} onClick={() => select(e.id)} title={e.label}>
                        <ArrowRight className={e.b === node ? 'reverse' : ''} size={15} />
                        {e.b === node ? e.a.name : e.b.name}
                        <ChevronRight size={15} />
                      </a>
                    ))}
              </div>
              {!edge && <ButtonLink to={href('Evidence', node.id)}>Inspect evidence</ButtonLink>}
            </>
          )}
        </aside>
      </div>
      <div className="bar trailHead">
        <h2>Path history</h2>
        <span className="muted">18 Dec 2026 · UTC</span>
      </div>
      <div className="trail">
        {[...nodes].reverse().map((n) => (
          <a href={href('Evidence', n.id)} key={n.id}>
            <code>{n.time}</code>
            <code>{n.id}</code>
            <b>{n.name}</b>
            <span>{n.by}</span>
            <ArrowUpRight size={16} />
          </a>
        ))}
      </div>
    </>
  )
}
