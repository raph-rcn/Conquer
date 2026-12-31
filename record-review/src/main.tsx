import { useEffect, useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  LayoutDashboard,
  Network,
  Orbit,
  Workflow,
  Activity,
  TableProperties,
  Files,
  Layers3,
  ScrollText,
  PanelLeft,
  Search,
  Moon,
  Sun,
  ArrowUpRight,
  ChevronRight,
  CalendarDays,
  SlidersHorizontal,
  Check,
  CircleSlash,
  BadgeCheck,
  Archive,
  Menu,
  FolderClosed,
  type LucideIcon,
} from 'lucide-react'
import { cases, nodes, day, at } from './records'
import { pages, pageSlug, href, Modal } from './ui'
import { AssetGraph, endpointLabels } from './AssetGraph'
import { Overview, CaseTable, Dossier } from './Overview'
import { Investigation } from './Investigation'
import { Orchestration } from './Orchestration'
import { ArchivePages } from './Archive'
import './style.css'
import './responsive.css'
const appName = 'Conquer'
const preferencePrefix = 'conquer-'

function savedPreference(key: 'theme' | 'compact') {
  // Keep the user's existing appearance choices after the rename.
  return localStorage.getItem(preferencePrefix + key) ?? localStorage.getItem('margin-' + key)
}

const icons: LucideIcon[] = [
  LayoutDashboard,
  Network,
  Orbit,
  Workflow,
  Activity,
  TableProperties,
  Files,
  Layers3,
  ScrollText,
]
function Mark() {
  return (
    <svg className="mark" width="32" height="32" viewBox="0 0 32 32" aria-hidden="true">
      <path fill="currentColor" d="M1 22V10L15 2v12z" />
      <path fill="currentColor" d="M1 30v-5l17-10V5l6-3v16z" />
      <path fill="currentColor" d="M11 28l16-9V9l4-2v17l-15 7z" />
    </svg>
  )
}
function route() {
  const [path, query] = location.hash.slice(2).split('?')
  const [slug, rawId = ''] = path.split('/')
  const page = pages.find((p) => pageSlug(p) === slug) ?? 'Overview'
  return { page, id: decodeURIComponent(rawId), params: new URLSearchParams(query) }
}
function QuickSearch() {
  const [q, setQ] = useState('')
  const items = [
    ...pages.map((p) => ({ title: p, sub: 'Go to', url: href(p) })),
    ...cases.map((c) => ({ title: c.title, sub: c.id, url: href('Cases', c.id) })),
    ...cases.map((c) => ({
      title: endpointLabels[c.record][0],
      sub: c.record,
      url: href('Asset Graph', c.record),
    })),
    ...nodes.map((n) => ({ title: n.name, sub: n.id, url: href('Evidence', n.id) })),
  ]
  const result = items.filter((i) => (i.title + ' ' + i.sub).toLowerCase().includes(q.trim().toLowerCase()))
  return (
    <>
      <label className="searchbox">
        <Search />
        <input
          autoFocus
          aria-label="Search archive"
          placeholder="Page, endpoint, case or evidence ID…"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && result[0]) {
              e.currentTarget.closest('dialog')?.querySelector('a')?.click()
            }
          }}
        />
      </label>
      <div className="results">
        {result.map((i) => (
          <a href={i.url} key={i.url}>
            <code>{i.sub}</code>
            {i.title}
            <ArrowUpRight size={15} />
          </a>
        ))}
        {!result.length && <p>No finding, page or evidence matches that search.</p>}
      </div>
    </>
  )
}
function App() {
  const [{ page, id, params }, setRoute] = useState(route)
  const query = new URLSearchParams(location.search)
  const [dark, setDark] = useState(() => (query.get('theme') ?? savedPreference('theme')) === 'dark')
  const [compact, setCompact] = useState(() => savedPreference('compact') === 'yes')
  const [collapsed, setCollapsed] = useState(false)
  const [modal, open] = useState('')
  const close = () => open('')
  function chooseTheme(useDark: boolean) {
    localStorage.setItem(preferencePrefix + 'theme', useDark ? 'dark' : 'light')
    setDark(useDark)
  }
  const title = page === 'Cases' && id ? 'Finding detail' : page
  useEffect(() => {
    const navigate = () => {
      const r = route()
      setRoute(r)
      close()
      if (page !== r.page || (page === 'Cases' && id !== r.id)) {
        window.scrollTo(0, 0)
        document.getElementById('main')?.focus({ preventScroll: true })
      }
    }
    const keys = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key === 'k') {
        event.preventDefault()
        open('Search')
      }
    }
    window.addEventListener('hashchange', navigate)
    window.addEventListener('keydown', keys)
    document.title = title + ' · ' + appName + ' · Demo data'
    return () => {
      window.removeEventListener('hashchange', navigate)
      window.removeEventListener('keydown', keys)
    }
  }, [page, id, title])
  const nav = (
    <>
      <a className="logo" href={href('Overview')} aria-label={appName + ' overview'}>
        <Mark />
        <span>{appName}</span>
      </a>
      <nav aria-label="Engagement pages">
        {pages.map((p, i) => {
          const Icon = icons[i]
          return (
            <div className="navgroup" key={p}>
              {(i === 0 || p === 'Evidence') && (
                <div className="groupName">{i === 0 ? 'Engagement' : 'Review'}</div>
              )}
              <a
                className="navitem"
                title={p}
                aria-label={collapsed ? p : undefined}
                aria-current={page === p ? 'page' : undefined}
                href={href(p)}
              >
                <Icon />
                <span>{p}</span>
                {p === 'Cases' && <small>{cases.length}</small>}
              </a>
            </div>
          )
        })}
        <div className="saved">
          <div className="groupName">Quick views</div>
          <a className="navitem" href={href('Cases', '', '?state=Incomplete')}>
            <CircleSlash />
            Incomplete findings
          </a>
          <a className="navitem" href={href('Cases', '', '?state=Verified')}>
            <BadgeCheck />
            Verified findings
          </a>
        </div>
      </nav>
      <div className="navfoot">
        <button
          className="navitem"
          onClick={() => open('Appearance')}
          aria-label="Appearance"
          title="Appearance"
        >
          <SlidersHorizontal />
          <span>Appearance</span>
        </button>
        <div className="identity">
          <div className="initials">MC</div>
          <div>
            <strong>Maya Chen</strong>
            <small>Verification lead</small>
          </div>
        </div>
      </div>
    </>
  )
  const content =
    page === 'Overview' ? (
      <Overview />
    ) : page === 'Orchestration' ? (
      <Orchestration />
    ) : page === 'Asset Graph' ? (
      <AssetGraph id={id} />
    ) : page === 'Investigation' ? (
      <Investigation id={id} params={params} />
    ) : page === 'Cases' ? (
      id ? (
        <Dossier id={id} />
      ) : (
        <>
          <h1>Cases</h1>
          <p className="lead">Verification decisions from the {day} engagement.</p>
          <CaseTable key={params.toString()} initial={params.get('state') || ''} />
        </>
      )
    ) : (
      <ArchivePages page={page} id={id} params={params} />
    )
  return (
    <div
      className={
        'app conquer' +
        (dark ? ' dark' : '') +
        (compact ? ' compact' : '') +
        (collapsed ? ' collapsed' : '')
      }
      onClick={(e) => {
        if ((e.target as Element).closest('a')) close()
      }}
    >
      <a
        href="#main"
        className="skip"
        onClick={(e) => {
          e.preventDefault()
          document.getElementById('main')?.focus()
        }}
      >
        Skip to content
      </a>
      <aside className="rail">{nav}</aside>
      <div className="body">
        <header>
          <button
            className="icon mobileNav"
            aria-label="Open navigation"
            onClick={() => open('Navigation')}
          >
            <Menu />
          </button>
          <button
            className="icon collapse"
            aria-label={collapsed ? 'Expand navigation' : 'Collapse navigation'}
            onClick={() => setCollapsed((v) => !v)}
          >
            <PanelLeft />
          </button>
          <div className="crumbs">
            <a href={href('Overview')}>
              <FolderClosed size={16} />
              Northstar
            </a>
            <ChevronRight size={14} />
            <strong>{title}</strong>
          </div>
          <div className="tools">
            <span className="demo">DEMO DATA</span>
            <button
              className="openSearch"
              aria-keyshortcuts="Meta+k Control+k"
              onClick={() => open('Search')}
            >
              <Search size={16} />
              <span className="searchCaption">Search</span>
              <kbd>⌘ K</kbd>
            </button>
            <button
              className="icon"
              aria-label={dark ? 'Use light theme' : 'Use dark theme'}
              title={dark ? 'Use light theme' : 'Use dark theme'}
              onClick={() => chooseTheme(!dark)}
            >
              {dark ? <Sun /> : <Moon />}
            </button>
          </div>
        </header>
        <main id="main" tabIndex={-1}>
          {content}
        </main>
        <footer>
          <span>
            <Archive size={14} />
            Read-only engagement archive
          </span>
          <span>
            <CalendarDays size={14} />
            {day} · {at}
          </span>
        </footer>
      </div>
      {modal && (
        <Modal key={modal} title={modal} close={close}>
          {modal === 'Search' ? (
            <QuickSearch />
          ) : modal === 'Navigation' ? (
            <div className="mobileMenu">{nav}</div>
          ) : (
            <>
              <div role="group" aria-label="Theme" className="themeChoices">
                {['Light', 'Dark'].map((name) => {
                  const useDark = name === 'Dark'
                  return (
                    <button
                      key={name}
                      className="choice"
                      aria-pressed={dark === useDark}
                      onClick={() => chooseTheme(useDark)}
                    >
                      {useDark ? <Moon size={17} /> : <Sun size={17} />}
                      {name}
                      {dark === useDark && <Check size={16} />}
                    </button>
                  )
                })}
              </div>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={compact}
                  onChange={(e) => {
                    setCompact(e.target.checked)
                    localStorage.setItem(preferencePrefix + 'compact', e.target.checked ? 'yes' : 'no')
                  }}
                />
                Compact table rows
              </label>
            </>
          )}
        </Modal>
      )}
    </div>
  )
}
createRoot(document.getElementById('root')!).render(<App />)
