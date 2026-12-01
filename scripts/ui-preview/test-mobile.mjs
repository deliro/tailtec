import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFile, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Chromium, findChromium } from '../browser-bench.mjs'

const directory = process.argv[2]
const fixtures = new Map()
for (const page of ['saved', 'full', 'empty']) {
  const raw = await readFile(join(directory, `portal-${page}.http`), 'utf8')
  const boundary = raw.indexOf('\r\n\r\n')
  const [_, ...headerLines] = raw.slice(0, boundary).split('\r\n')
  const headers = Object.fromEntries(headerLines.map(line => {
    const colon = line.indexOf(':')
    return [line.slice(0, colon), line.slice(colon + 1).trim()]
  }))
  fixtures.set('/' + page, [headers, raw.slice(boundary + 4)])
}
const submitted = []
const server = createServer(async (req, res) => {
  let page = req.url
  if (req.method === 'POST') {
    let body = ''
    for await (const chunk of req) body += chunk
    submitted.push({ path: req.url, params: new URLSearchParams(body) })
    page = '/empty'
  }
  if (fixtures.has(page)) {
    const [headers, body] = fixtures.get(page)
    res.writeHead(200, headers).end(body)
  } else {
    res.writeHead(404).end()
  }
})
server.listen(0, '127.0.0.1')
await once(server, 'listening')
const origin = `http://127.0.0.1:${server.address().port}`
const profile = await mkdtemp(join(tmpdir(), 'tailtec-portal-preview-'))
const chrome = new Chromium(findChromium(), profile)
const deadline = AbortSignal.timeout(20000)
try {
  const { targetId } = await chrome.send('Target.createTarget', { url: 'about:blank' }, deadline)
  const { sessionId } = await chrome.send('Target.attachToTarget', { targetId, flatten: true }, deadline)
  const send = (method, params = {}) => chrome.send(method, params, deadline, sessionId)
  const evaluate = async expression => {
    const { result, exceptionDetails } = await send('Runtime.evaluate', { expression, returnByValue: true })
    assert.equal(exceptionDetails, undefined)
    return result.value
  }
  const capture = async name => {
    const { data } = await send('Page.captureScreenshot', { format: 'png' })
    await writeFile(join(directory, name + '.png'), Buffer.from(data, 'base64'))
  }
  await send('Page.enable')
  await send('Emulation.setTouchEmulationEnabled', { enabled: true })
  for (const [width, height] of [[320, 720], [390, 844]]) {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: true })
    for (const [page, expectedCount] of [['saved', 4], ['full', 32], ['empty', 0]]) {
      await send('Page.navigate', { url: origin + '/' + page })
      const report = await evaluate(`({
        rows: [...document.querySelectorAll('li')].map(row => ({
          ssid: row.querySelector('bdi').textContent,
          encoded: row.querySelector('input').value,
          action: row.querySelector('form').getAttribute('action'),
        })),
        passwordType: document.querySelector('#password').type,
        viewport: innerWidth,
        scrollWidth: document.documentElement.scrollWidth,
        containsStoredPassword: document.documentElement.innerHTML.includes('SYNTHETIC-NOT-RENDERED'),
        retry: document.body.innerText.includes('Предыдущий профиль'),
      })`)
      assert.equal(report.rows.length, expectedCount)
      assert.equal(report.viewport, width)
      assert.equal(report.scrollWidth, width)
      assert.equal(report.passwordType, 'password')
      assert.equal(report.containsStoredPassword, false)
      assert.equal(report.retry, page === 'empty')
      for (const row of report.rows) {
        assert.equal(row.action, '/delete')
        assert.equal(Buffer.from(row.encoded, 'hex').toString('utf8'), row.ssid)
      }
      if (expectedCount) assert.equal(report.rows[0].ssid, '&<> "fixture" \' network')
      await capture(`portal-${page}-${width}`)
    }
  }
  await send('Page.navigate', { url: origin + '/saved' })
  await evaluate("document.querySelector('li form button').click()")
  for (let attempt = 0; attempt < 10 && submitted.length < 1; attempt++) {
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  assert.equal(submitted[0]?.path, '/delete')
  assert.equal(Buffer.from(submitted[0].params.get('ssid'), 'hex').toString('utf8'), '&<> "fixture" \' network')
  await send('Page.navigate', { url: origin + '/empty' })
  await evaluate(`document.querySelector('#ssid').value = 'Local Fixture';
    document.querySelector('#password').value = 'temporary-fixture-only';
    document.querySelector('form[action="/configure"]').requestSubmit()`)
  for (let attempt = 0; attempt < 10 && submitted.length < 2; attempt++) {
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  assert.equal(submitted[1]?.path, '/configure')
  assert.equal(submitted[1].params.get('ssid'), 'Local Fixture')
  assert.equal(submitted[1].params.get('password'), 'temporary-fixture-only')
  console.log(JSON.stringify({ mobile_widths: [320, 390], fixture_counts: [4, 32, 0], forms_verified: 2 }))
} finally {
  await chrome.close()
  await rm(profile, { recursive: true, force: true })
  server.closeAllConnections()
  server.close()
}
