import { marked } from 'marked'
import fs from 'node:fs'
const sections = {
  DESIGN: 'Design',
  ATLAS: 'Research',
  VALIDATION: 'Validation',
  DIRECTION: 'Visual brief',
}
const link = (v) => v.replace(/^(DESIGN|ATLAS|VALIDATION|DIRECTION)\.md$/, '#$1').replace(/^\.\.\//, '')
const body = Object.entries(sections)
  .map(([id, title]) => {
    const rendered = marked
      .parse(fs.readFileSync('review/' + id + '.md', 'utf8'))
      .replace(
        /href="([^"]+)"/g,
        (_, v) =>
          'href="' +
          (v.startsWith('../') || v.endsWith('.md') ? link(v) : v.startsWith('http') ? v : 'review/' + v) +
          '"',
      )
      .replaceAll('<table>', '<div class="scroll"><table>')
      .replaceAll('</table>', '</table></div>')
    return '<section id="' + id + '">' + rendered + '</section>'
  })
  .join('')
const menu = Object.entries(sections)
  .map(([k, v]) => '<a href="#' + k + '">' + v + '</a>')
  .join('')
const html =
  '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Conquer · Design and validation</title><style>' +
  fs.readFileSync('checks/guide.css', 'utf8') +
  '</style></head><body><header><nav><strong>Conquer</strong>' +
  menu +
  '<a href="conquer.html">Open Conquer ↗</a></nav></header><main><div class="hero"><small>DEMO DATA &nbsp; / &nbsp; Conquer</small><h1>Finding review</h1><p>Trace a verified finding from the recorded effect to the original request and response.</p><a href="conquer.html?theme=light#/investigation/E-026"><img src="captures/final/light-map-1280x800.png" alt="Conquer evidence map with the verified export finding selected. Open the interactive prototype."></a></div>' +
  body +
  '</main></body></html>'
fs.writeFileSync('Review.html', html)
