import { chromium } from 'playwright-core'
import fs from 'node:fs'
import { pathToFileURL } from 'node:url'

const root = pathToFileURL('conquer.html')
for (const folder of ['final', 'orchestration']) fs.mkdirSync('captures/' + folder, { recursive: true })
const views = {
  overview: 'overview',
  assets: 'asset-graph',
  map: 'investigation/E-026',
  case: 'cases/IR-284',
  coverage: 'coverage',
  evidence: 'evidence/E-022',
  activity: 'activity',
  report: 'report',
  cases: 'cases',
  rejected: 'cases/IR-281',
}
const tasks = []
for (const theme of ['light', 'dark']) {
  for (const [width, height] of [
    [1440, 900],
    [1280, 800],
    [820, 1180],
    [390, 844],
  ]) {
    for (const [name, route] of Object.entries(views)) {
      if (width !== 1440 && ['report', 'activity', 'cases', 'rejected'].includes(name)) continue
      const file = 'final/' + [theme, name, width + 'x' + height].join('-')
      tasks.push({ file, theme, width, height, route })
    }
  }
}

for (const [name, width, height, steps = 0] of [
  ['hierarchy', 1440, 900],
  ['tablet', 820, 1180],
  ['phone', 390, 844],
  ['deleted', 1280, 800, 1],
  ['list', 1280, 800, 2],
  ['dark', 1440, 900, 2],
]) {
  tasks.push({
    file: 'orchestration/' + name,
    route: 'orchestration',
    theme: name === 'dark' ? 'dark' : 'light',
    width,
    height,
    steps,
    list: name === 'list',
  })
}

const browser = await chromium.launch({ channel: process.env.CHANNEL || 'chrome' })
try {
  await Promise.all(
    Array.from({ length: 3 }, async () => {
      const p = await browser.newPage({ reducedMotion: 'reduce' })
      p.setDefaultTimeout(4000)
      while (tasks.length) {
        const { file, theme, width, height, route, steps = 0, list } = tasks.shift()
        await p.setViewportSize({ width, height })
        await p.goto('about:blank')
        await p.goto(root + '?theme=' + theme + '#/' + route)
        await p.locator('h1').first().waitFor()
        for (let i = 0; i < steps; i++) await p.getByRole('button', { name: 'Next change' }).click()
        if (list) await p.locator('.or-top .seg button').last().click()
        await p.evaluate(async () => {
          await document.fonts.ready
          await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))
        })
        const overflow = await p.evaluate(() => document.documentElement.scrollWidth - innerWidth)
        if (overflow) throw new Error(file + ' exceeds the viewport by ' + overflow + 'px')
        await p.screenshot({ path: 'captures/' + file + '.png' })
      }
    }),
  )
} finally {
  await browser.close()
}
