import { chromium } from 'playwright-core'
import { pathToFileURL } from 'node:url'
import fs from 'node:fs'
const root = pathToFileURL('conquer.html')
const browser = await chromium.launch({ channel: process.env.CHANNEL || 'chrome' })
const log = [],
  tokens = []
const pages = [
  'overview',
  'orchestration',
  'asset-graph',
  'investigation/E-026',
  'investigation/L-05',
  'investigation/E-022?view=list',
  'cases/IR-284',
  'cases/IR-281',
  'cases',
  'coverage',
  'evidence/E-022',
  'activity',
  'report',
]
const groups = ['light', 'dark'].flatMap((theme) => [1440, 390].map((width) => ({ theme, width })))
function contrast(a, b) {
  const lum = (s) =>
    (s.length === 4 ? s.replace(/[a-f0-9]/gi, (c) => c + c) : s)
      .match(/[a-f0-9]{2}/gi)
      .reduce((tot, v, i) => {
        const n = parseInt(v, 16) / 255
        return tot + [0.2126, 0.7152, 0.0722][i] * (n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4)
      }, 0)
  const l = lum(a),
    r = lum(b)
  return (Math.max(l, r) + 0.05) / (Math.min(l, r) + 0.05)
}
await Promise.all(
  groups.map(async ({ theme, width }) => {
    const p = await browser.newPage({
      viewport: { width, height: width === 390 ? 844 : 900 },
      reducedMotion: 'reduce',
    })
    for (const view of pages) {
      await p.goto('about:blank')
      await p.goto(root + '?theme=' + theme + '#/' + view)
      await p.waitForSelector('h1')
      await p.evaluate(() => document.fonts.ready)
      if (view === 'overview' && width === 1440) {
        const vars = await p.evaluate(() => {
          const s = getComputedStyle(document.querySelector('.app'))
          return Object.fromEntries(
            [...s]
              .filter((k) => k.startsWith('--'))
              .sort()
              .map((k) => [k.substring(2), s.getPropertyValue(k).trim()]),
          )
        })
        for (const fg of [
          'ink',
          'sub',
          'brand',
          'green',
          'amber',
          'purple',
          'blue',
          'red',
          'focus',
          'railText',
          'on',
          'edge',
          'c1',
          'c2',
          'c3',
        ]) {
          const bg = fg === 'railText' ? 'rail' : fg === 'on' ? 'action' : 'panel'
          const ratio = contrast(vars[fg], vars[bg])
          tokens.push([theme, fg, vars[fg], bg, vars[bg], ratio.toFixed(2)])
        }
      }
      await p.addScriptTag({ path: 'node_modules/axe-core/axe.min.js' })
      const result = await p.evaluate(async () => {
        const r = await axe.run(document, {
          runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'] },
        })
        return {
          widthExcess: document.documentElement.scrollWidth - innerWidth,
          issues: r.violations.map((v) => [
            v.id,
            v.nodes.length,
            v.nodes.slice(0, 2).map((n) => n.target + ' ' + n.failureSummary),
          ]),
          incomplete: r.incomplete.map((i) => i.id),
        }
      })
      log.push({ theme, width, view, ...result })
      if (result.issues.length || result.widthExcess)
        console.log(theme, width, view, JSON.stringify(result.issues), result.widthExcess)
    }
  }),
)
await browser.close()
fs.writeFileSync('review/axe.json', JSON.stringify(log, null, 2))
fs.writeFileSync(
  'review/contrast.csv',
  'theme,foreground,value,background,value,ratio\n' + tokens.map((row) => row.join(',')).join('\n') + '\n',
)
console.log(
  log.length + ' views, ' + log.filter((i) => i.issues.length || i.widthExcess).length + ' with issues',
)
