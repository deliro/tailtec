#!/usr/bin/env node
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { performance } from 'node:perf_hooks'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import { pathToFileURL } from 'node:url'
import { Chromium, findChromium, lockEndpoint, parseSocks } from './browser-bench.mjs'

const networkErrorCodes = new Set([
  'net::ERR_ABORTED', 'net::ERR_FAILED', 'net::ERR_TIMED_OUT', 'net::ERR_NETWORK_CHANGED',
  'net::ERR_INTERNET_DISCONNECTED', 'net::ERR_ADDRESS_UNREACHABLE', 'net::ERR_NAME_NOT_RESOLVED',
  'net::ERR_DNS_TIMED_OUT', 'net::ERR_CONNECTION_TIMED_OUT', 'net::ERR_CONNECTION_RESET',
  'net::ERR_CONNECTION_CLOSED', 'net::ERR_CONNECTION_REFUSED', 'net::ERR_CONNECTION_ABORTED',
  'net::ERR_CONNECTION_FAILED', 'net::ERR_PROXY_CONNECTION_FAILED', 'net::ERR_TUNNEL_CONNECTION_FAILED',
  'net::ERR_SOCKS_CONNECTION_FAILED', 'net::ERR_SOCKS_CONNECTION_HOST_UNREACHABLE',
  'net::ERR_SSL_PROTOCOL_ERROR', 'net::ERR_SSL_VERSION_OR_CIPHER_MISMATCH',
  'net::ERR_CERT_COMMON_NAME_INVALID', 'net::ERR_CERT_DATE_INVALID', 'net::ERR_CERT_AUTHORITY_INVALID',
  'net::ERR_CERT_INVALID', 'net::ERR_TOO_MANY_REDIRECTS', 'net::ERR_EMPTY_RESPONSE',
  'net::ERR_INVALID_RESPONSE', 'net::ERR_CONTENT_LENGTH_MISMATCH', 'net::ERR_INCOMPLETE_CHUNKED_ENCODING',
  'net::ERR_HTTP2_PROTOCOL_ERROR', 'net::ERR_QUIC_PROTOCOL_ERROR', 'net::ERR_BLOCKED_BY_CLIENT',
  'net::ERR_BLOCKED_BY_RESPONSE',
])

function networkError(value) {
  return networkErrorCodes.has(value) ? value : undefined
}

function protocol(value) {
  return ['http:', 'https:', 'http/1.0', 'http/1.1', 'h2', 'h3', 'about:', 'chrome-error:'].includes(value)
    ? value : 'other'
}

function responseDetails(response) {
  const details = {}
  if (Number.isInteger(response.status)) details.http_status = response.status
  if (typeof response.protocol === 'string') details.protocol = protocol(response.protocol)
  if (['unknown', 'neutral', 'insecure', 'secure', 'info', 'insecure-broken'].includes(response.securityState)) {
    details.security_state = response.securityState
  }
  if (typeof response.connectionReused === 'boolean') details.connection_reused = response.connectionReused
  if (response.timing) {
    const timing = response.timing
    const intervals = {
      proxy_ms: [timing.proxyStart, timing.proxyEnd],
      dns_ms: [timing.dnsStart, timing.dnsEnd],
      connect_ms: [timing.connectStart, timing.connectEnd],
      tls_ms: [timing.sslStart, timing.sslEnd],
      request_to_headers_ms: [timing.sendStart, timing.receiveHeadersEnd],
    }
    for (const [name, [start, end]] of Object.entries(intervals)) {
      if (Number.isFinite(start) && Number.isFinite(end) && start >= 0 && end >= start) {
        details[name] = Math.round(end - start)
      }
    }
  }
  return details
}

const resourceTypes = new Set([
  'Document', 'Stylesheet', 'Image', 'Media', 'Font', 'Script', 'TextTrack', 'XHR', 'Fetch',
  'Prefetch', 'EventSource', 'WebSocket', 'Manifest', 'SignedExchange', 'Ping', 'CSPViolationReport', 'Preflight',
])
const initiatorTypes = new Set(['parser', 'script', 'preload', 'SignedExchange', 'preflight'])
const maxResourceEntries = 8

function requestLocation(input, targetPath) {
  if (typeof input !== 'string') return {}
  try {
    const { origin, pathname } = new URL(input)
    const extension = /\.([a-z0-9]+)$/i.exec(pathname)?.[1].toLowerCase()
    let path = 'other'
    if (pathname === targetPath) path = 'navigation_path'
    else if (pathname === '/') path = 'root'
    else if (['js', 'mjs', 'cjs'].includes(extension)) path = 'script'
    else if (extension === 'css') path = 'stylesheet'
    else if (['woff', 'woff2', 'ttf', 'otf'].includes(extension)) path = 'font'
    else if (['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'avif'].includes(extension)) path = 'image'
    return { origin, path }
  } catch {
    return {}
  }
}

function resourceSnapshot(page, navigation, main) {
  const origin = main?.location.origin ?? page.origin
  const frame = navigation?.frameId ?? main?.frameId
  const describe = request => {
    const { events, type, initiator, location } = request
    const stage = events.failed_ms !== undefined ? 'failed' : events.finished_ms !== undefined ? 'finished'
      : events.response_ms !== undefined ? 'awaiting_completion' : 'awaiting_headers'
    return {
      type, stage, ...events,
      ...(initiator && { initiator }),
      ...(location.origin && { same_origin: location.origin === origin }),
      ...(location.origin === origin && { same_origin_path_kind: location.path }),
      ...(frame && request.frameId && { frame: request.frameId === frame ? 'top' : 'subframe' }),
    }
  }
  const pending = []
  let pendingCount = 0
  for (const request of page.activeRequests.values()) {
    if (request === main) continue
    pendingCount++
    if (pending.length < maxResourceEntries) pending.push(describe(request))
  }
  return {
    pending_count: pendingCount,
    pending,
    recent: page.recentRequests.filter(request => request !== main).map(describe),
  }
}

export function createSmokeObserver() {
  const sessions = new Map()
  const networkErrors = new Map()
  function onEvent({ method, params, sessionId }) {
    const page = sessions.get(sessionId)
    if (!page) return
    const { requestId, loaderId, frameId, type } = params ?? {}
    const timestamp = () => Math.round(performance.now() - page.started)
    const record = url => {
      const request = page.activeRequests.get(requestId) ?? { location: {}, events: { redirects: 0 } }
      if (typeof type === 'string') request.type = resourceTypes.has(type) ? type : 'Other'
      request.type ??= 'Other'
      request.loaderId ??= loaderId
      request.frameId ??= frameId
      if (url) request.location = requestLocation(url, page.targetPath)
      if (request.type === 'Document') page.documents.set(requestId, request)
      page.activeRequests.set(requestId, request)
      return request
    }
    switch (method) {
      case 'Network.requestWillBeSent': {
        page.network.requests++
        const url = params.request?.url
        const request = record(url)
        if (type === 'Document' && url?.split('#', 1)[0] === page.url) request.matchesTarget = true
        if (initiatorTypes.has(params.initiator?.type)) request.initiator = params.initiator.type
        request.events.request_ms ??= timestamp()
        if (params.redirectResponse) {
          request.events.redirects++
          request.events.last_redirect_ms = timestamp()
          request.events.last_redirect = responseDetails(params.redirectResponse)
          delete request.events.response_ms
          delete request.events.response
        }
        break
      }
      case 'Network.responseReceived': {
        page.network.responses++
        if (type === 'Document') page.responses.set(loaderId, params.response)
        const request = record(params.response.url)
        request.events.response_ms = timestamp()
        request.events.response = responseDetails(params.response)
        break
      }
      case 'Network.loadingFinished':
      case 'Network.loadingFailed': {
        const request = page.activeRequests.get(requestId)
        if (method === 'Network.loadingFinished') {
          page.network.finished++
          if (!request) break
          request.events.finished_ms = timestamp()
        } else {
          page.network.failed++
          const error = networkError(params.errorText) ?? 'Other network error'
          networkErrors.set(error, (networkErrors.get(error) ?? 0) + 1)
          const failed = request ?? record()
          failed.events.failed_ms = timestamp()
          failed.events.error = error
          if (typeof params.canceled === 'boolean') failed.events.canceled = params.canceled
        }
        page.recentRequests.push(page.activeRequests.get(requestId))
        if (page.recentRequests.length > maxResourceEntries) page.recentRequests.shift()
        page.activeRequests.delete(requestId)
        break
      }
    }
  }
  return { sessions, networkErrors, onEvent }
}

export async function openPage(chrome, url, signal, index, observer) {
  const started = performance.now()
  const elapsed = () => Math.round(performance.now() - started)
  const { origin, pathname: targetPath } = new URL(url)
  const page = {
    started, url: url.split('#', 1)[0], origin, targetPath, documents: new Map(), responses: new Map(),
    activeRequests: new Map(), recentRequests: [],
    network: { requests: 0, responses: 0, finished: 0, failed: 0 },
  }
  let phase = 'create_target'
  const phases = {}
  let navigation
  let dom
  const diagnostics = timedOut => {
    const documents = [...page.documents.values()]
    const matchingLoader = navigation?.loaderId && documents.find(document =>
      document.loaderId === navigation.loaderId &&
      (!navigation.frameId || !document.frameId || navigation.frameId === document.frameId))
    const main = matchingLoader || (!navigation?.loaderId && documents.find(document => document.matchesTarget))
    const details = {
      phase, elapsed_ms: elapsed(), phases, network: { ...page.network },
      navigation_reply_received: Boolean(navigation),
    }
    if (navigation) {
      details.navigation_loader_present = Boolean(navigation.loaderId)
      details.navigation_loader_document_response = page.responses.has(navigation.loaderId)
      if (navigation.errorText) details.navigation_error = networkError(navigation.errorText) ?? 'Other network error'
      if (typeof navigation.isDownload === 'boolean') details.navigation_is_download = navigation.isDownload
    }
    if (dom) details.dom = dom
    if (main) {
      details.main_document = { correlation: matchingLoader ? 'navigation_loader' : 'request_url', ...main.events }
    }
    if (timedOut) details.subresources = resourceSnapshot(page, navigation, main)
    return details
  }
  const failed = error => ({ index, verified: false, error, diagnostics: diagnostics(error === 'Deadline reached') })
  try {
    const { targetId } = await chrome.send('Target.createTarget', { url: 'about:blank' }, signal)
    phases.target_created_ms = elapsed()
    phase = 'attach_target'
    const { sessionId } = await chrome.send('Target.attachToTarget', { targetId, flatten: true }, signal)
    phases.target_attached_ms = elapsed()
    observer.sessions.set(sessionId, page)
    phase = 'enable_network'
    await chrome.send('Network.enable', {}, signal, sessionId)
    phases.network_enabled_ms = elapsed()
    phase = 'navigate'
    navigation = await chrome.send('Page.navigate', { url }, signal, sessionId)
    phases.navigate_reply_ms = elapsed()
    if (navigation.errorText) return failed(networkError(navigation.errorText) ?? 'Navigation failed')
    while (!signal.aborted) {
      const response = page.responses.get(navigation.loaderId)
      phase = 'evaluate_dom'
      const { result: { value } } = await chrome.send('Runtime.evaluate', {
        expression: `({ ready: document.readyState !== 'loading', protocol: location.protocol,
                        chars: document.body?.innerText.trim().length ?? 0 })`,
        returnByValue: true,
      }, signal, sessionId)
      dom = { evaluated_ms: elapsed(), value_observed: Boolean(value) }
      if (typeof value?.ready === 'boolean') dom.ready = value.ready
      if (typeof value?.protocol === 'string') dom.protocol = protocol(value.protocol)
      if (Number.isSafeInteger(value?.chars) && value.chars >= 0) dom.body_text_chars = value.chars
      if (response && value?.ready) {
        const verified = response.status >= 200 && response.status < 300 &&
          value.protocol === 'https:' && value.chars > 0
        phase = 'evaluated'
        return {
          index, verified, http_status: response.status, body_text_chars: value.chars,
          elapsed_ms: elapsed(), ...(!verified && { diagnostics: diagnostics() }),
        }
      }
      phase = 'waiting_to_evaluate_dom'
      await delay(150, undefined, { signal })
    }
    return failed('Deadline reached')
  } catch {
    return failed(signal.aborted ? 'Deadline reached' : 'Browser command failed')
  }
}

async function run(executable, socks, urls, deadline, stop) {
  const profile = await mkdtemp(join(tmpdir(), 'tailtec-https-smoke-'))
  let chrome
  try {
    const setup = AbortSignal.any([stop, AbortSignal.timeout(15000)])
    chrome = new Chromium(executable, profile, socks)
    const version = await chrome.send('Browser.getVersion', {}, setup)
    const observer = createSmokeObserver()
    chrome.onEvent = observer.onEvent
    const signal = AbortSignal.any([stop, AbortSignal.timeout(deadline)])
    const pages = await Promise.all(urls.map(async (url, index) => {
      const { origin, pathname } = new URL(url)
      return { url: origin + pathname, ...await openPage(chrome, url, signal, index + 1, observer) }
    }))
    return {
      mode: socks ? 'socks5' : 'direct', browser: version.product,
      verified_all: pages.every(page => page.verified), pages,
      observed_network_errors: Object.fromEntries(observer.networkErrors),
    }
  } finally {
    try {
      await chrome?.close()
    } finally {
      await rm(profile, { recursive: true, force: true, maxRetries: 3 })
    }
  }
}

async function main() {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      help: { type: 'boolean' },
      chrome: { type: 'string' },
      socks: { type: 'string' },
      'deadline-ms': { type: 'string', default: '20000' },
    },
  })
  if (values.help) {
    console.log('Usage: node scripts/browser-smoke.mjs --socks ESP_IPV4:PORT [--chrome PATH] [--deadline-ms 20000] HTTPS_URL [HTTPS_URL ...]')
    return
  }
  if (positionals.length < 1 || positionals.length > 4) throw new Error('Supply 1–4 ordinary HTTPS URLs')
  const urls = positionals.map(input => {
    const url = new URL(input)
    if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Use HTTPS URLs without credentials')
    return url.href
  })
  const deadline = Number(values['deadline-ms'])
  if (!Number.isInteger(deadline) || deadline < 1000 || deadline > 60000) throw new Error('Deadline must be 1000–60000 ms')
  const socks = values.socks === undefined ? undefined : parseSocks(values.socks)
  const chrome = values.chrome ?? findChromium()
  const stop = new AbortController()
  const interrupt = () => stop.abort(new Error('HTTPS smoke interrupted'))
  process.on('SIGTERM', interrupt)
  process.on('SIGINT', interrupt)
  let unlock
  const scenarios = []
  try {
    if (socks) unlock = await lockEndpoint(socks, stop.signal)
    scenarios.push(await run(chrome, undefined, urls, deadline, stop.signal))
    if (socks) scenarios.push(await run(chrome, socks, urls, deadline, stop.signal))
    stop.signal.throwIfAborted()
  } finally {
    await unlock?.()
    process.removeListener('SIGTERM', interrupt)
    process.removeListener('SIGINT', interrupt)
    console.log(JSON.stringify({ workload: 'Live HTTPS browser navigation', scenarios }, null, 2))
  }
  if (scenarios.some(scenario => !scenario.verified_all)) process.exitCode = 1
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    process.stderr.write(error.message + '\n')
    process.exitCode = 1
  })
}
