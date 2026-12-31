import fs from 'node:fs'
const assets = fs.readdirSync('dist/assets')
const bundle = (ext) => fs.readFileSync('dist/assets/' + assets.find((x) => x.endsWith(ext)), 'utf8')
const doc = fs
  .readFileSync('dist/index.html', 'utf8')
  .replace(/^[ \t]*<script[^>]+><\/script>\r?\n?/m, '')
  .replace(/<link[^>]+stylesheet[^>]+>/, () => '<style>' + bundle('.css') + '</style>')
  .replace(
    '</body>',
    () =>
      '<script type="module">' + bundle('.js').replaceAll('</script', '<\\/script') + '</script></body>',
  )
fs.writeFileSync('conquer.html', doc)
