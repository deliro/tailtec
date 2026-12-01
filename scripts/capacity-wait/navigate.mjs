import { createHash } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { Chromium, findChromium } from '../browser-bench.mjs'

const [url, expectedHash, socks, seconds, guardPort, executable] = process.argv.slice(2)
const binding = 'tailtecCapacityDocument'
const report = (kind, fields = {}) => process.stdout.write(JSON.stringify({ kind, ...fields }) + '\n')
const profile = await mkdtemp(join(tmpdir(), 'tailtec-capacity-chrome-'))
const interrupted = new AbortController()
process.once('SIGINT', () => interrupted.abort())
process.once('SIGTERM', () => interrupted.abort())
let chrome
try {
  const target = JSON.stringify(new URL(url).origin + '/')
  const permitted = JSON.stringify(socks ? `SOCKS5 ${socks}` : 'DIRECT')
  const blocked = JSON.stringify(`PROXY 127.0.0.1:${guardPort}`)
  const pac = `function FindProxyForURL(url, host) { return url.indexOf(${target}) === 0 ? ${permitted} : ${blocked}; }`
  const proxyPacUrl = `data:application/x-ns-proxy-autoconfig;base64,${Buffer.from(pac).toString('base64')}`
  chrome = new Chromium(executable || findChromium(), profile, undefined, undefined, undefined, { proxyPacUrl })
  const setup = AbortSignal.any([interrupted.signal, AbortSignal.timeout(12000)])
  const version = await chrome.send('Browser.getVersion', {}, setup)
  const { targetId } = await chrome.send('Target.createTarget', { url: 'about:blank' }, setup)
  const { sessionId } = await chrome.send('Target.attachToTarget', { targetId, flatten: true }, setup)
  const setupPage = (method, params = {}) => chrome.send(method, params, setup, sessionId)
  await Promise.all([
    setupPage('Page.enable'), setupPage('Network.enable'), setupPage('Runtime.enable'),
    setupPage('Runtime.addBinding', { name: binding }),
  ])
  report('browser', { version: version.product, revision: version.revision })
  const signal = AbortSignal.any([interrupted.signal, AbortSignal.timeout(Number(seconds) * 1000)])
  const started = performance.now()
  const requests = new Map()
  const identify = ({ requestId, loaderId }) => ({ request_id: requestId, loader_id: loaderId })
  const event = (kind, fields) => report(kind, { t_ms: Math.round(performance.now() - started), ...fields })
  let committedLoader
  let markerLoader
  let resolveVerified
  const verified = new Promise(resolve => { resolveVerified = resolve })
  const checkVerified = () => {
    if (!markerLoader || markerLoader !== committedLoader) return
    const request = [...requests.values()].find(value =>
      value.loaderId === markerLoader && value.finished && value.status === 200)
    if (request) resolveVerified(request)
  }
  chrome.onEvent = ({ method, params = {}, sessionId: source }) => {
    if (source !== sessionId) return
    const { requestId } = params
    if (method === 'Network.requestWillBeSent' && params.type === 'Document' && params.request.url === url) {
      const request = { requestId, loaderId: params.loaderId }
      requests.set(requestId, request)
      event('document_request', identify(request))
    } else if (method === 'Network.responseReceived' && requests.has(requestId)) {
      const request = requests.get(requestId)
      request.status = params.response.status
      event('document_response', { ...identify(request), status: request.status })
    } else if (method === 'Network.loadingFailed' && requests.has(requestId)) {
      event('document_request_error', {
        ...identify(requests.get(requestId)),
        error: /^net::ERR_[A-Z0-9_]+$/.test(params.errorText) ? params.errorText : 'other',
      })
    } else if (method === 'Network.loadingFinished' && requests.has(requestId)) {
      const request = requests.get(requestId)
      request.finished = true
      event('document_finished', identify(request))
      checkVerified()
    } else if (method === 'Page.frameNavigated' && !params.frame.parentId) {
      const { frame } = params
      if (frame.url !== url && frame.unreachableUrl !== url) return
      const committed = frame.url === url && !frame.unreachableUrl
      committedLoader = committed ? frame.loaderId : undefined
      event('frame_navigation', { loader_id: frame.loaderId, committed })
      checkVerified()
    } else if (method === 'Runtime.bindingCalled' && params.name === binding) {
      if (createHash('sha256').update(params.payload).digest('hex') === expectedHash) markerLoader = committedLoader
      checkVerified()
    }
  }
  // The sole explicit navigation. Chromium may subsequently auto-reload its error page.
  const command = chrome.send('Page.navigate', { url }, signal, sessionId).then(result => {
    event('navigate_reply', {
      loader_id: result.loaderId,
      error: result.errorText && (/^net::ERR_[A-Z0-9_]+$/.test(result.errorText) ? result.errorText : 'other'),
    })
  }, () => event('navigate_command_failed'))
  const deadline = new Promise(resolve => signal.addEventListener('abort', () => resolve(null), { once: true }))
  const result = await Promise.race([verified, deadline])
  if (result) await command
  event('browser_result', result ? { verified: true, ...identify(result), marker_sha256: expectedHash } : { verified: false })
} catch {
  report('browser_setup_failed')
  process.exitCode = 1
} finally {
  try {
    await chrome?.close()
  } finally {
    await rm(profile, { recursive: true, force: true, maxRetries: 3 })
  }
}
