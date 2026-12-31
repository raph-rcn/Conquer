import { chromium } from 'playwright-core'
import fs from 'node:fs'
import assert from 'node:assert/strict'
import { pathToFileURL } from 'node:url'
const browser = await chromium.launch({ channel: process.env.CHANNEL || 'chrome' })
const p = await browser.newPage({ viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })
p.setDefaultTimeout(3200)
const url = pathToFileURL('conquer.html').href
const errors = [],
  requests = [],
  ok = []
p.on('pageerror', (e) => errors.push(e.message))
p.on('request', (req) => {
  if (/^http/.test(req.url())) requests.push(req.url())
})
const $ = (s) => p.locator(s),
  go = async (v) => {
    await p.goto(url + '?theme=light#/' + v)
    await $('h1').first().waitFor()
    await p.waitForTimeout(100)
  }
const click = async (s) => $(s).first().click(),
  see = async (s) => p.getByText(s, { exact: true }).first().waitFor(),
  done = (s) => {
    ok.push(s)
    console.log('PASS', s)
  }

async function checkAssetCircles(plot, width) {
  await p.evaluate(() => document.fonts.ready)
  assert.equal(await plot.locator('.ag-group, .ag-legend').count(), 0)
  const legend = $('.ag-legend a.ag-group')
  assert.equal(await legend.count(), 5)
  for (const name of ['api.northstar.test', 'app.northstar.test', 'auth.northstar.test', 'partner.northstar.test', 'widgets.northstar.test']) {
    assert(await legend.filter({ hasText: name }).isVisible(), 'Missing legend entry ' + name)
  }
  const bubbles = plot.locator('.ag-doc')
  assert.equal(await bubbles.count(), 12)
  const issues = await bubbles.evaluateAll((nodes) => {
    const plotBounds = nodes[0].closest('.ag-plot').getBoundingClientRect()
    const errors = []
    const circles = []
    const tolerance = 1
    for (const node of nodes) {
      const { left, top, width, height } = node.getBoundingClientRect()
      const x = left + width / 2
      const y = top + height / 2
      const radius = Math.min(width, height) / 2
      const code = node.querySelector('code')
      const label = code?.textContent || node.getAttribute('href')
      if (
        left < plotBounds.left ||
        top < plotBounds.top ||
        left + width > plotBounds.right ||
        top + height > plotBounds.bottom
      )
        errors.push(label + ' clipped by plot')
      const style = getComputedStyle(node)
      const rounded = ['TopLeft', 'TopRight', 'BottomLeft', 'BottomRight'].every((corner) => {
        const value = style['border' + corner + 'Radius']
        const pixels = value.endsWith('%') ? (parseFloat(value) * width) / 100 : parseFloat(value)
        return pixels + tolerance >= radius
      })
      if (!radius || Math.abs(width - height) > tolerance || !rounded)
        errors.push(label + ' is not circular')
      const box = code?.getBoundingClientRect()
      if (!box?.width || !box.height) errors.push(label + ' has no visible code')
      else {
        const dx = Math.max(x - box.left, box.right - x)
        const dy = Math.max(y - box.top, box.bottom - y)
        if (Math.hypot(dx, dy) > radius + tolerance) errors.push(label + ' label outside circle')
      }
      for (const other of circles) {
        if (Math.hypot(x - other.x, y - other.y) + tolerance < radius + other.radius)
          errors.push(label + ' overlaps ' + other.label)
      }
      circles.push({ x, y, radius, label })
    }
    return errors
  })
  assert.deepEqual(issues, [], 'Asset Graph geometry at ' + width + 'px')
}

try {
  await go('overview')
  assert.equal(await p.title(), 'Overview · Conquer · Demo data')
  assert.equal(await $('.rail .logo span').textContent(), 'Conquer')
  assert.equal(await $('.rail .logo').getAttribute('aria-label'), 'Conquer overview')
  await see('DEMO DATA')
  await p.keyboard.press('Tab')
  assert(
    await $('.skip').evaluate(
      (e) => e === document.activeElement && getComputedStyle(e).outlineStyle === 'solid',
    ),
  )
  await p.keyboard.press('Enter')
  assert(await $('main').evaluate((e) => document.activeElement === e))
  await p.keyboard.press('Control+k')
  await $('dialog input').fill('IR-281')
  await p.keyboard.press('Enter')
  await see('Search predicate looks injectable')
  await go('overview')
  await click('.openSearch')
  await p.keyboard.press('Escape')
  assert.equal(await $('dialog').count(), 0)
  done('Skip link, visible focus, keyboard search, Enter navigation and Escape dismissal')
  await click('.intro .btn')
  await see('Attack paths')
  assert.equal(await $('.joint').count(), 8)
  assert.equal(await $('.vertex').count(), 8)
  await click('.joint[href*="L-05"]')
  await see('Derived from two path steps')
  assert.equal(await $('.endpoint').count(), 2)
  await click('.endpoint a')
  await see('Ownership mismatch')
  await click('.reading .seg button:nth-child(2)')
  await see('Object owner and requesting session')
  assert.deepEqual(await $('.difference code:last-child').allTextContents(), ['Alder', 'Birch'])
  await click('.differenceNote a')
  await p.locator('.reading h2').filter({ hasText: 'Access log' }).waitFor()
  await click('.reading>a')
  await see('Attack paths')
  done('Relationship to both evidence nodes, redacted difference, corroboration and map return')
  await click('.zoom button:last-child')
  await see('125%')
  await click('.zoom button:nth-child(2)')
  await see('100%')
  await click('.focusbtn')
  assert.equal(await $('.vertex').count(), 2)
  await click('.focusbtn')
  await $('.mapTools input').fill('unmatched')
  await see('Selection outside filter')
  await click('.inspector button')
  await click('.mapTools .seg button:last-child')
  assert.equal(await $('.recordRow').count(), 8)
  assert.equal(await $('.rel').count(), 8)
  await click('.recordRow[href*="E-021"]')
  await see('Object register')
  await click('.inspector .btn')
  await see('Object owner and requesting session')
  done('Zoom, focus, empty filter, complete relationship list and evidence navigation')
  await click('a[href="#/asset-graph"]')
  const assetDocs = $('.ag-plot .ag-doc')
  const assetView = (name) => $('.ag-tools .seg').getByRole('button', { name, exact: true })
  const assetSearch = $('.ag-search input, input.ag-search')
  await assetDocs.first().waitFor()
  assert.equal(await assetDocs.count(), 12)
  assert.equal(await $('.ag-group').count(), 5)
  const billing = $('.ag-legend [data-area="api.northstar.test"]')
  await billing.hover()
  await $('.ag-active[data-area="api.northstar.test"]').waitFor({ state: 'attached' })
  assert.equal(await $('.ag-active .ag-doc').count(), 3)
  await p.mouse.move(0, 0)
  await $('.ag-active').waitFor({ state: 'detached' })
  await billing.focus()
  await $('.ag-active[data-area="api.northstar.test"]').waitFor({ state: 'attached' })
  await p.keyboard.press('Enter')
  await $('.ag-info h2').filter({ hasText: 'api.northstar.test' }).waitFor()
  assert.equal(await $('.ag-fullRow').count(), 3)
  assert.equal(await billing.getAttribute('aria-current'), 'true')
  done('Legend highlights an asset on hover and focus, and opens it with Enter')
  const monthlyPath = '/exports/:id'
  const labels = await assetDocs.locator('code').allTextContents()
  assert.equal(labels.length, 12)
  assert.equal(new Set(labels).size, 12)
  assert(labels.every((label) => label.startsWith('/')))
  await click('.ag-plot .ag-doc:not([href="#/asset-graph/AC-284"])')
  await assetSearch.fill(monthlyPath)
  assert.deepEqual(await assetDocs.locator('code').allTextContents(), [monthlyPath])
  assert.equal(await assetDocs.getAttribute('href'), '#/asset-graph/AC-284')
  await click('.ag-plot .ag-doc[href="#/asset-graph/AC-284"]')
  await p.waitForURL((u) => u.hash === '#/asset-graph/AC-284')
  assert.equal(p.url().split('#')[0], url + '?theme=light')
  assert.equal(await $('a[href="/exports/:id"]').count(), 0)
  const linkedCase = $('.ag-info a[href="#/cases/IR-284"]')
  await linkedCase.first().waitFor()
  assert.equal((await $('.ag-info h2').first().innerText()).trim(), monthlyPath)
  await assetSearch.clear()
  await assetView('List').click()
  assert.equal(await $('.ag-row').count(), 12)
  assert.deepEqual((await $('.ag-row code').allTextContents()).sort(), labels.sort())
  assert.equal(await $('.ag-row[href="#/asset-graph/AC-284"] code').textContent(), monthlyPath)
  for (const id of ['AC-284', 'IR-284']) {
    await assetSearch.fill(id)
    assert.equal(await $('.ag-row').count(), 1)
  }
  await assetSearch.fill('unmatched')
  assert.equal(await $('.ag-row').count(), 0)
  await assetSearch.clear()
  assert.equal(await $('.ag-row').count(), 12)
  await assetView('Graph').click()
  await assetDocs.first().waitFor()
  assert.equal(await assetDocs.count(), 12)
  await click('.ag-plot .ag-doc[href="#/asset-graph/AC-284"]')
  await p.reload()
  await linkedCase.first().click()
  await see('Cross-tenant export exposes owner canary')
  done('Asset Graph, five assets, 12 endpoint labels, filtered list, selection and finding deep link')
  await go('overview')
  await click('.chartTable')
  assert.equal(await $('.intervals tbody tr').count(), 36)
  assert.equal(
    (await $('.intervals tbody tr td:last-child').allTextContents()).reduce((a, b) => a + Number(b), 0),
    385,
  )
  await p.keyboard.press('Escape')
  done('Chart table parity, 36 bins and 385 requests')
  const selected = $('.bin.current')
  await selected.focus()
  await p.keyboard.press('ArrowRight')
  assert.equal(
    await p.evaluate(() => document.activeElement.getAttribute('aria-label').slice(0, 5)),
    '13:35',
  )
  await p.keyboard.press('ArrowLeft')
  await p.keyboard.press('Enter')
  await see('24 of 385 requests')
  await click('.timeline .btn')
  assert.equal(await $('.timeline button:not(.btn)').count(), 24)
  await click('.timeline button:nth-child(23)')
  await $('.indexDetail pre').waitFor()
  const item = JSON.parse(await $('.indexDetail pre').textContent())
  await p.reload()
  await see(item.id)
  assert.equal(JSON.parse(await $('.indexDetail pre').textContent()).id, item.id)
  done('Keyboard chart drill-down, 24 requests and durable request deep link')
  await go('coverage')
  await $('select').selectOption({ label: 'Missing' })
  assert.equal(await $('.ledger tbody tr').count(), 2)
  await click('.req2')
  await p.locator('dialog h2').first().waitFor()
  await click('dialog .btn')
  await p.locator('h1').filter({ hasText: 'Refresh token survives logout' }).waitFor()
  await go('coverage')
  const download = p.waitForEvent('download', { timeout: 10000 })
  await click('.pageHeading button')
  const file = await download
  assert.equal(
    fs
      .readFileSync(await file.path(), 'utf8')
      .trim()
      .split('\n').length,
    13,
  )
  done('Incomplete-check filter, item explanation and CSV with 12 findings')
  await go('cases')
  await $('.caseHead select').selectOption({ label: 'Rejected' })
  assert.equal(await $('.caseTable tbody tr').count(), 3)
  await click('th:nth-child(2) button')
  assert.equal(await $('th:nth-child(2)').getAttribute('aria-sort'), 'ascending')
  await click('a[href*="IR-281"]')
  await see('Excluded')
  await go('report')
  assert.equal(await $('article').count(), 3)
  assert.equal(await $('.report .rejected').count(), 0)
  await p.emulateMedia({ media: 'print' })
  assert.equal(await $('.rail').isVisible(), false)
  assert.equal(await $('.report .eyebrow').isVisible(), true)
  await p.emulateMedia({ media: 'screen' })
  done('Sorted rejected findings, decision exclusion, verified-only report, print visibility')
  await go('overview')
  await click('a[href="#/orchestration"]')
  const currentRole = () => $('.or-selected .or-name').textContent()
  const nextChange = '[aria-label="Next change"]'
  const playback = '.or-controls .primary'
  assert.equal(await $(playback).textContent(), 'Play demo')
  assert.equal(await currentRole(), 'Control check')
  assert.deepEqual(await $('.or-key b').allTextContents(), ['8', '1', '1'])
  await click(nextChange)
  assert.equal(await currentRole(), 'Route mapper')
  assert.equal(await $('.or-absent').count(), 1)
  assert.deepEqual(await $('.or-key b').allTextContents(), ['8', '1', '0'])
  await click(nextChange)
  assert.equal(await currentRole(), 'Scope guard')
  assert.equal(await $('.or-absent').count(), 0)
  assert.equal(await $('.or-new').count(), 1)
  await click('.or-top .seg button:last-child')
  assert.equal(await $('.or-list .or-tile').count(), 10)
  await click('.or-parent')
  assert.equal(await currentRole(), 'Recon')
  await click('.or-parent')
  assert.equal(await currentRole(), 'Swarm lead')
  await click('.or-top .seg button:first-child')
  await click('[aria-label="Previous change"]')
  await $('.or-entry').nth(1).click()
  assert.equal(await currentRole(), 'Control check')
  await $('.or-track input').focus()
  await p.keyboard.press('Home')
  assert.equal(await $('.or-tile').count(), 5)
  await p.keyboard.press('End')
  assert.equal(await $(playback).textContent(), 'Replay demo')
  assert(await $(nextChange).isDisabled())
  await click(playback)
  assert.equal(await $(playback).textContent(), 'Pause demo')
  await click('.or-branch .or-agent')
  assert.equal(await $(playback).textContent(), 'Play demo')
  done('Orchestration creation, deletion, parent links, list, history, keyboard timeline and replay')
  await go('overview')
  await click('.tools .icon')
  await $('.app.dark').waitFor()
  await click('.rail .navfoot button')
  const theme = (name) => $('dialog').getByRole('button', { name, exact: true })
  assert.equal(await theme('Dark').getAttribute('aria-pressed'), 'true')
  await theme('Light').click()
  await $('.app:not(.dark)').waitFor()
  if (!(await $('dialog').isVisible())) await click('.rail .navfoot button')
  await $('dialog').getByRole('checkbox', { name: 'Compact table rows' }).check()
  await p.keyboard.press('Escape')
  assert(await $('.app.compact').isVisible())
  done('Light and dark themes and compact table rows')
  await p.setViewportSize({ width: 390, height: 844 })
  await p.reload()
  await click('.mobileNav')
  await click('dialog a[href="#/orchestration"]')
  await click('.or-branch .or-agent')
  await $('.or-info:focus').waitFor()
  await click('.or-return')
  assert(await $('.or-selected').evaluate((e) => document.activeElement === e))
  done('Phone Orchestration details and focus return')
  await click('.mobileNav')
  await click('dialog a[href="#/investigation"]')
  await $('.recordRows').waitFor()
  await click('.recordRow[href*="E-022"]')
  await click('.inspector .btn')
  await see('Object owner and requesting session')
  await $('.jump select').selectOption('E-023')
  await p.locator('.reading h2').filter({ hasText: 'Access log' }).waitFor()
  done('Phone navigation, list inspector and evidence selector')
  const over = []
  for (const width of [320, 390, 720, 820, 980, 1100, 1101, 1280, 1440, 1600, 1920, 2560, 3440]) {
    await p.setViewportSize({ width, height: 900 })
    for (const route of [
      'overview',
      'orchestration',
      'asset-graph',
      'cases',
      'cases/IR-284',
      'investigation/E-026',
      'coverage',
      'activity',
      'evidence/E-022',
      'report',
    ]) {
      await p.goto(url + '?theme=light#/' + route)
      await p.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r))))
      if (route === 'asset-graph') {
        const plot = $('.ag-plot')
        await plot.waitFor()
        await checkAssetCircles(plot, width)
        assert.equal(await plot.locator('.ag-root').count(), 0)
        const connectors = plot.locator('svg:not(.lucide) :is(line, polyline, path:not(.ag-hull))')
        assert.equal(await connectors.count(), 0, 'Unexpected graph connector at ' + width + 'px')
        const pseudoLines = await plot
          .locator('.ag-cluster, .ag-members, .ag-doc')
          .evaluateAll((nodes) =>
            nodes.flatMap((node) =>
              ['::before', '::after']
                .filter((pseudo) => !['none', 'normal'].includes(getComputedStyle(node, pseudo).content))
                .map((pseudo) => node.className + pseudo),
            ),
          )
        assert.deepEqual(pseudoLines, [], 'Unexpected CSS connectors at ' + width + 'px')
      }
      const excess = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth)
      if (excess > 0) over.push([width, route, excess])
    }
  }
  assert.deepEqual(over, [])
  await p.setViewportSize({ width: 1440, height: 1200 })
  await p.goto(url + '?theme=light#/overview')
  await $('.bars').waitFor()
  const tallChart = await $('.bars').evaluate((e) => e.getBoundingClientRect().height)
  assert(tallChart > 126, 'Chart did not grow with the viewport height')
  await p.goto(url + '?theme=light#/orchestration')
  await $('.or-tree').waitFor()
  const tallOr = await $('.or-tree').evaluate((e) => e.getBoundingClientRect().height)
  assert(tallOr > 620, 'Orchestration did not grow with the viewport height')
  await p.goto(url + '?theme=light#/asset-graph')
  await $('.ag-stage').waitFor()
  const tallAg = await $('.ag-stage').evaluate((e) => e.getBoundingClientRect().height)
  assert(tallAg > 760, 'Asset Graph did not grow with the viewport height')
  done('Chart, Orchestration and Asset Graph grow with a taller viewport')
  done('Asset Graph has a separate five-asset legend and 12 distinct circles containing their labels')
  done('Asset Graph has no central node or connectors at desktop and phone widths')
  done('No page-level overflow at 13 widths across 10 routes with reduced motion')
  assert.deepEqual(errors, [])
  assert.deepEqual(requests, [])
  done('No page errors or HTTP requests in the offline walkthrough')
  fs.writeFileSync('review/interaction.txt', ok.map((s) => 'PASS  ' + s).join('\n') + '\n')
} finally {
  await browser.close()
}
