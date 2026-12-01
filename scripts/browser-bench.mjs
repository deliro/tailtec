#!/usr/bin/env node
import { execFile, spawn } from 'node:child_process'
import { once, setMaxListeners } from 'node:events'
import { readdirSync } from 'node:fs'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { createSecureServer } from 'node:http2'
import { createServer as createTcpServer, isIPv4 } from 'node:net'
import { homedir, tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { parseArgs, promisify } from 'node:util'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { createHash, randomUUID, X509Certificate } from 'node:crypto'

const BINDING = 'tailtecBenchReport'
const CHUNK_BYTES = 16 * 1024
const PROBE_BYTES = 1024
const NETWORK_ERRORS = new Set([
  'ERR_ABORTED', 'ERR_ADDRESS_UNREACHABLE', 'ERR_CONNECTION_ABORTED', 'ERR_CONNECTION_CLOSED',
  'ERR_CONNECTION_FAILED', 'ERR_CONNECTION_REFUSED', 'ERR_CONNECTION_RESET',
  'ERR_CONNECTION_TIMED_OUT', 'ERR_CONTENT_LENGTH_MISMATCH', 'ERR_EMPTY_RESPONSE',
  'ERR_FAILED', 'ERR_HTTP2_PROTOCOL_ERROR', 'ERR_INVALID_HTTP_RESPONSE',
  'ERR_INVALID_RESPONSE', 'ERR_NAME_NOT_RESOLVED', 'ERR_NETWORK_CHANGED',
  'ERR_PROXY_CONNECTION_FAILED', 'ERR_SOCKS_CONNECTION_FAILED', 'ERR_SOCKS_CONNECTION_HOST_UNREACHABLE',
  'ERR_TIMED_OUT',
])
const HELP = `Usage: node scripts/browser-bench.mjs --bind MAC_IPV4 [--socks ESP_IPV4:PORT]

Runs fresh Chromium profiles through a direct baseline and, when supplied, a
stock SOCKS5 proxy. Use the Mac's LAN IPv4 for the controlled HTTP origins.
Without --socks, --bind 127.0.0.1 runs a local baseline.

  --chrome PATH          Chromium executable (default: newest Playwright cache)
  --netlog-dir PATH      New directory for filtered Chromium NetLog counters
  --tabs 1,2,4,8         Ascending tab counts
  --origins 4            Independent HTTP/1.1 origins on different local ports
  --transfer-kib 192     Payload of each of four paced transfers per tab
  --pace-ms 15           Time between server writes of 16 KiB
  --tab-gap-ms 40        Time between starting tab navigations
  --http2                Serve TLS HTTP/2 with an ephemeral OpenSSL certificate
  --attribution          Include probe latency percentiles by network phase
  --serial-assets        Wait for each asset to finish before starting the next in its tab
  --deadline-ms 20000    Measured workload deadline per scenario
  --help                 Show this help

Emits JSON. A successful direct baseline is required for a zero exit status.
Proxy request failures are measurements and are reported in their scenario.
`

function integer(value, name, min, max) {
  const result = Number(value)
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(result) || result < min || result > max) {
    throw new Error(`--${name} must be an integer from ${min} to ${max}`)
  }
  return result
}

export function parseConfig(args) {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean' },
      bind: { type: 'string' },
      socks: { type: 'string' },
      chrome: { type: 'string' },
      'netlog-dir': { type: 'string' },
      tabs: { type: 'string', default: '1,2,4,8' },
      origins: { type: 'string', default: '4' },
      'transfer-kib': { type: 'string', default: '192' },
      'pace-ms': { type: 'string', default: '15' },
      'tab-gap-ms': { type: 'string', default: '40' },
      http2: { type: 'boolean' },
      attribution: { type: 'boolean' },
      'serial-assets': { type: 'boolean' },
      'deadline-ms': { type: 'string', default: '20000' },
    },
  })
  if (values.help) return { help: true }
  if (!values.bind || !isIPv4(values.bind) || values.bind === '0.0.0.0') {
    throw new Error('--bind must be the IPv4 address of the Mac hosting the HTTP origins')
  }
  let socks
  if (values.socks !== undefined) {
    if (values.bind.startsWith('127.')) throw new Error('--socks needs a LAN --bind address')
    socks = parseSocks(values.socks)
  }
  const tabs = values.tabs.split(',').map(value => integer(value, 'tabs', 1, 32))
  if (tabs.some((count, index) => index > 0 && count <= tabs[index - 1])) {
    throw new Error('--tabs must be an ascending list without duplicates')
  }
  return {
    bind: values.bind,
    socks,
    chrome: values.chrome,
    netlogDir: values['netlog-dir'] === undefined ? undefined : resolve(values['netlog-dir']),
    tabs,
    origins: integer(values.origins, 'origins', 2, 8),
    transferBytes: 1024 * integer(values['transfer-kib'], 'transfer-kib', 16, 2048),
    paceMs: integer(values['pace-ms'], 'pace-ms', 0, 1000),
    tabGapMs: integer(values['tab-gap-ms'], 'tab-gap-ms', 0, 1000),
    ...(values.http2 ? { http2: true } : {}),
    ...(values.attribution ? { attribution: true } : {}),
    serialAssets: values['serial-assets'] ?? false,
    deadlineMs: integer(values['deadline-ms'], 'deadline-ms', 1000, 180000),
  }
}

export function parseSocks(value) {
  const [host, port, extra] = value.split(':')
  if (!isIPv4(host) || !port || extra !== undefined) throw new Error('--socks needs ESP_IPV4:PORT')
  return `${host}:${integer(port, 'socks port', 1, 65535)}`
}

export function findChromium() {
  const cache = join(homedir(), 'Library', 'Caches', 'ms-playwright')
  const binaries = []
  for (const entry of readdirSync(cache).filter(name => /^chromium-\d+$/.test(name))
    .sort((a, b) => Number(b.slice(9)) - Number(a.slice(9)))) {
    const versionDir = join(cache, entry)
    for (const platform of readdirSync(versionDir).filter(name => name.startsWith('chrome-mac'))) {
      const platformDir = join(versionDir, platform)
      for (const app of readdirSync(platformDir).filter(name => name.endsWith('.app'))) {
        const executable = app.slice(0, -4)
        const binDir = join(platformDir, app, 'Contents', 'MacOS')
        if (readdirSync(binDir).includes(executable)) binaries.push(join(binDir, executable))
      }
    }
  }
  if (!binaries.length) throw new Error('Chromium was not found in the Playwright cache; use --chrome')
  return binaries[0]
}

export function makeWorkload(origins, tabs, transferBytes, token) {
  const plans = [
    ['probe', 0, 0],
    ['transfer', 0, 18],
    ['transfer', 1, 25],
    ['transfer', 2, 32],
    ['transfer', 3, 39],
    ['probe', 1, 85],
    ['probe', 3, 170],
  ]
  return Array.from({ length: tabs }, (_, tab) => {
    const documentPath = `/${token}/${tab}/page`
    const resources = plans.map(([kind, offset, atMs], index) => {
      const path = `/${token}/${tab}/asset-${index}`
      const origin = (tab + offset) % origins.length
      return {
        kind, atMs, path, origin, url: origins[origin] + path,
        size: kind === 'probe' ? PROBE_BYTES : transferBytes,
        seed: (tab * plans.length + index) % 251,
      }
    })
    const origin = tab % origins.length
    return { tab, documentPath, origin, url: origins[origin] + documentPath, resources }
  })
}

export function payload(size, seed) {
  const result = Buffer.alloc(size)
  for (let index = 0; index < size; index++) result[index] = (seed + index) % 251
  return result
}

function documentBody(plan, token, { deadlineMs, serialAssets }) {
  return `<!doctype html><meta charset="utf-8"><title>Tailtec tab ${plan.tab + 1}</title>
<main data-token="${token}:${plan.tab}">Tailtec browser benchmark tab ${plan.tab + 1}</main>
<script>
'use strict'
const report = event => globalThis.${BINDING}(JSON.stringify(event))
report({ kind: 'document', marker: document.querySelector('main').dataset.token })
const load = async asset => {
    const started = performance.now()
    const controller = new AbortController()
    const deadline = setTimeout(() => controller.abort(), ${deadlineMs})
    let errorCode = 'fetch_failed'
    try {
      const response = await fetch(asset.url, { signal: controller.signal, cache: 'no-store' })
      if (!response.ok) {
        errorCode = 'http_error'
        throw new Error()
      }
      const bytes = new Uint8Array(await response.arrayBuffer())
      if (bytes.length !== asset.size) {
        errorCode = 'length_mismatch'
        throw new Error()
      }
      for (let index = 0; index < bytes.length; index++) {
        if (bytes[index] !== (asset.seed + index) % 251) {
          errorCode = 'content_mismatch'
          throw new Error()
        }
      }
      report({ kind: 'asset', path: asset.path, ms: performance.now() - started, bytes: bytes.length })
    } catch {
      report({ kind: 'asset', path: asset.path, ms: performance.now() - started,
        error: controller.signal.aborted ? 'aborted' : errorCode })
    } finally {
      clearTimeout(deadline)
    }
}
const assets = ${JSON.stringify(plan.resources)}
if (${serialAssets}) {
  ;(async () => {
    for (const asset of assets) await load(asset)
  })()
} else {
  for (const asset of assets) setTimeout(() => load(asset), asset.atMs)
}
</script>`
}

async function serveAsset(response, asset, paceMs) {
  const body = payload(asset.size, asset.seed)
  response.writeHead(200, {
    'Content-Type': 'application/octet-stream',
    'Content-Length': body.length,
    'Access-Control-Allow-Origin': '*',
  })
  response.flushHeaders()
  const intervals = new AbortController()
  response.once('close', () => intervals.abort())
  for (let offset = 0; offset < body.length; offset += CHUNK_BYTES) {
    if (offset && paceMs) await delay(paceMs, undefined, { signal: intervals.signal })
    if (response.destroyed) return
    const chunk = body.subarray(offset, offset + CHUNK_BYTES)
    if (!response.write(chunk)) await once(response, 'drain', { signal: intervals.signal })
  }
  response.end()
}

export async function fixtureCertificate(profile, bind, signal) {
  const directory = await mkdtemp(join(profile, 'tls-'))
  const certPath = join(directory, 'origin.pem')
  const keyPath = join(directory, 'origin.key')
  try {
    await promisify(execFile)('openssl', [
      'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=Tailtec benchmark', '-addext', `subjectAltName=IP:${bind}`,
      '-out', certPath, '-keyout', keyPath,
    ], { signal })
    const [cert, key] = await Promise.all([readFile(certPath), readFile(keyPath)])
    const publicKey = new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' })
    return { cert, key, spki: createHash('sha256').update(publicKey).digest('base64') }
  } catch (error) {
    throw new Error('Cannot generate an HTTP/2 fixture certificate with OpenSSL', { cause: error })
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
}

async function startOrigins(config, signal, tls) {
  const state = {
    active_sockets: 0, peak_open_sockets: 0, sockets_accepted: 0,
    active_requests: 0, peak_inflight_requests: 0, requests_started: 0,
    responses_finished: 0, responses_aborted: 0, socket_peers: {},
    ...(tls ? { tls_connections: 0, tls_h2_connections: 0, h2_sessions: 0, h2_requests: 0 } : {}),
  }
  const sockets = new Set()
  const sessions = new Set()
  const routes = new Map()
  const servers = []
  const close = async () => {
    for (const session of sessions) session.destroy()
    for (const socket of sockets) socket.destroy()
    await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))))
  }
  try {
    for (let origin = 0; origin < config.origins; origin++) {
      const serve = (request, response) => {
        if (!tls) response.setHeader('Connection', 'close')
        response.setHeader('Cache-Control', 'no-store')
        const route = routes.get(request.url)
        if (request.method !== 'GET' || !route || route.origin !== origin) {
          response.writeHead(request.url === '/favicon.ico' ? 204 : 404).end()
          return
        }
        state.requests_started++
        route.receipt.origin_started++
        if (tls && request.httpVersionMajor === 2) state.h2_requests++
        state.active_requests++
        state.peak_inflight_requests = Math.max(state.peak_inflight_requests, state.active_requests)
        response.once('close', () => {
          state.active_requests--
          if (response.writableFinished) {
            state.responses_finished++
            route.receipt.origin_finished++
          } else {
            state.responses_aborted++
            route.receipt.origin_aborted++
          }
        })
        if (route.body !== undefined) {
          response.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': Buffer.byteLength(route.body),
          }).end(route.body)
        } else {
          serveAsset(response, route, route.kind === 'transfer' ? config.paceMs : 0)
            .catch(error => response.destroy(error))
        }
      }
      const server = tls
        ? createSecureServer({ cert: tls.cert, key: tls.key, allowHTTP1: false }, serve)
        : createServer(serve)
      if (tls) {
        server.on('secureConnection', socket => {
          state.tls_connections++
          if (socket.alpnProtocol === 'h2') state.tls_h2_connections++
        })
        server.on('session', session => {
          sessions.add(session)
          state.h2_sessions++
          session.once('close', () => sessions.delete(session))
        })
      }
      server.on('connection', socket => {
        sockets.add(socket)
        state.active_sockets++
        state.sockets_accepted++
        state.peak_open_sockets = Math.max(state.peak_open_sockets, state.active_sockets)
        const peer = socket.remoteAddress
        state.socket_peers[peer] = (state.socket_peers[peer] ?? 0) + 1
        socket.once('close', () => {
          sockets.delete(socket)
          state.active_sockets--
        })
      })
      servers.push(server)
      server.listen(0, config.bind)
      await once(server, 'listening', { signal })
    }
    const urls = servers.map(server => `http${tls ? 's' : ''}://${config.bind}:${server.address().port}`)
    return { urls, routes, state, close }
  } catch (error) {
    await close()
    throw error
  }
}

// Chromium exchanges NUL-terminated CDP JSON on inherited file descriptors 3 and 4.
export class Chromium {
  constructor(executable, profile, socks, netlog, fixtureSpki, { proxyPacUrl } = {}) {
    const args = [
      '--headless', '--remote-debugging-pipe', `--user-data-dir=${profile}`,
      '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
      '--disable-breakpad', '--disable-crash-reporter',
      '--disable-component-update', '--disable-sync', '--disable-background-timer-throttling',
      '--disable-renderer-backgrounding', '--disable-backgrounding-occluded-windows',
      ...(proxyPacUrl ? [`--proxy-pac-url=${proxyPacUrl}`] : socks
        ? [`--proxy-server=socks5://${socks}`, '--proxy-bypass-list=<-loopback>']
        : ['--no-proxy-server']),
      ...(fixtureSpki ? [`--ignore-certificate-errors-spki-list=${fixtureSpki}`] : []),
      ...(netlog ? [`--log-net-log=${netlog}`] : []),
      'about:blank',
    ]
    this.child = spawn(executable, args, { detached: true, stdio: ['ignore', 'ignore', 'pipe', 'pipe', 'pipe'] })
    this.pending = new Map()
    this.next = 0
    this.log = ''
    this.child.stderr.setEncoding('utf8')
    this.child.stderr.on('data', part => { this.log = (this.log + part).slice(-4096) })
    this.child.stdio[3].on('error', error => this.fail(error))
    this.child.stdio[4].on('error', error => this.fail(error))
    this.child.on('error', error => this.fail(error))
    this.exited = new Promise(resolve => this.child.once('close', resolve))
    this.child.once('exit', (code, signal) => {
      this.fail(new Error(`Chromium exited (${signal ?? code}): ${this.log.trim()}`))
    })
    let buffer = ''
    this.child.stdio[4].setEncoding('utf8')
    this.child.stdio[4].on('data', part => {
      buffer += part
      let split
      while ((split = buffer.indexOf('\0')) >= 0) {
        const message = JSON.parse(buffer.slice(0, split))
        buffer = buffer.slice(split + 1)
        if (message.id === undefined) this.onEvent?.(message)
        else this.pending.get(message.id)?.(message.error, message.result)
      }
    })
  }

  fail(error) {
    this.failure = error
    for (const finish of this.pending.values()) finish(error)
  }

  send(method, params, signal, sessionId) {
    if (this.failure) return Promise.reject(this.failure)
    return new Promise((resolve, reject) => {
      signal.throwIfAborted()
      const id = ++this.next
      const aborted = () => finish(signal.reason)
      const finish = (error, result) => {
        this.pending.delete(id)
        signal.removeEventListener('abort', aborted)
        if (error) reject(new Error(`${method}: ${error.message}`))
        else resolve(result)
      }
      this.pending.set(id, finish)
      signal.addEventListener('abort', aborted, { once: true })
      this.child.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + '\0')
    })
  }

  async cpu(signal) {
    try {
      const { processInfo } = await this.send('SystemInfo.getProcessInfo', {}, signal)
      return new Map(processInfo.map(process => [process.id, process.cpuTime]))
    } catch {
      return null
    }
  }

  async close() {
    if (!this.child.pid) return
    const kill = signal => {
      try {
        process.kill(-this.child.pid, signal)
      } catch (error) {
        if (error.code !== 'ESRCH') throw error
      }
    }
    // Give Chromium a chance to release its profile, then reap its process group.
    await this.send('Browser.close', {}, AbortSignal.timeout(500)).catch(() => {})
    await Promise.race([this.exited, delay(750)])
    kill('SIGTERM')
    await Promise.race([this.exited, delay(500)])
    kill('SIGKILL')
    await Promise.race([this.exited, delay(500)])
    for (const pipe of this.child.stdio) pipe?.destroy()
  }
}

const round = number => Math.round(number * 1000) / 1000

function networkError(value) {
  const code = typeof value === 'string' ? value.replace(/^net::/, '') : undefined
  return NETWORK_ERRORS.has(code) ? `net::${code}` : 'other'
}

function resultError(value) {
  return ['aborted', 'fetch_failed', 'http_error', 'length_mismatch', 'content_mismatch'].includes(value)
    ? value : 'other'
}

export function percentiles(samples) {
  if (!samples.length) return { count: 0, p50_ms: null, p95_ms: null }
  const sorted = [...samples].sort((a, b) => a - b)
  const percentile = value => round(sorted[Math.ceil(value * sorted.length) - 1])
  return { count: sorted.length, p50_ms: percentile(0.5), p95_ms: percentile(0.95) }
}

export function createTracker(pages, token, { http2, attribution } = {}) {
  const sessions = new Map()
  const requests = new Map()
  const records = new Map()
  const navigationErrors = new Map()
  const protocols = { h2: 0, other: 0, reused: 0 }
  const demand = { active_requests: 0, peak_outstanding_requests: 0 }
  for (const page of pages) {
    const receipt = { tab: page.tab, origin_started: 0, origin_finished: 0, origin_aborted: 0 }
    records.set(page.documentPath, { ...receipt, kind: 'document', origin: page.origin })
    for (const [slot, asset] of page.resources.entries()) {
      records.set(asset.path, { ...receipt, kind: asset.kind, origin: asset.origin, slot })
    }
  }

  let resolveDone
  const done = new Promise(resolve => { resolveDone = resolve })
  let remaining = records.size
  const complete = (record, result) => {
    if (record.result) return
    record.result = result
    if (--remaining === 0) resolveDone()
  }

  const onEvent = message => {
    const { method, params, sessionId } = message
    const page = sessions.get(sessionId)
    if (!page) return
    if (method === 'Runtime.bindingCalled' && params.name === BINDING) {
      const event = JSON.parse(params.payload)
      if (event.kind === 'document' && event.marker === `${token}:${page.tab}`) {
        complete(records.get(page.documentPath), event)
      } else if (event.kind === 'asset' && page.assets.has(event.path)) {
        complete(records.get(event.path), event)
      }
      return
    }
    if (method === 'Network.requestWillBeSent') {
      const path = new URL(params.request.url).pathname
      if (records.has(path)) {
        records.get(path).attempts = (records.get(path).attempts ?? 0) + 1
        const key = `${sessionId}:${params.requestId}`
        if (!requests.has(key)) {
          demand.active_requests++
          demand.peak_outstanding_requests = Math.max(demand.peak_outstanding_requests, demand.active_requests)
        }
        requests.set(key, { path, started: params.timestamp })
      }
    } else if (method === 'Network.responseReceived') {
      const request = requests.get(`${sessionId}:${params.requestId}`)
      if (!request) return
      const record = records.get(request.path)
      const status = params.response.status
      if (Number.isInteger(status) && status >= 100 && status <= 599) record.httpStatus = status
      if (http2) {
        protocols[params.response.protocol === 'h2' ? 'h2' : 'other']++
        if (params.response.connectionReused) protocols.reused++
      }
      if (attribution && record.kind === 'probe' && params.response.timing) {
        request.timing = params.response.timing
      }
    } else if (method === 'Network.loadingFinished' || method === 'Network.loadingFailed') {
      const key = `${sessionId}:${params.requestId}`
      const request = requests.get(key)
      if (!request) return
      requests.delete(key)
      demand.active_requests--
      const record = records.get(request.path)
      if (method === 'Network.loadingFailed') {
        record.networkErrors ??= []
        record.networkErrors.push(params.errorText)
      } else {
        record.browserFinished = (record.browserFinished ?? 0) + 1
        if (request.timing) record.phases = probeTiming(request.started, request.timing, params.timestamp)
      }
    }
  }

  return { sessions, records, navigationErrors, demand, done, onEvent, protocols }
}

function probeTiming(started, timing, finished) {
  const { requestTime, connectStart, connectEnd, sendStart, receiveHeadersEnd } = timing
  const beforeConnection = connectStart >= 0 ? connectStart : sendStart
  return {
    before_connection_ms: beforeConnection >= 0 ? Math.max(0, (requestTime - started) * 1000 + beforeConnection) : null,
    connect_ms: connectStart >= 0 && connectEnd >= connectStart ? connectEnd - connectStart : null,
    request_to_headers_ms: sendStart >= 0 && receiveHeadersEnd >= sendStart ? receiveHeadersEnd - sendStart : null,
    headers_to_finished_ms: receiveHeadersEnd >= 0
      ? Math.max(0, (finished - requestTime) * 1000 - receiveHeadersEnd)
      : null,
  }
}

export function probeStages(records) {
  const probes = [...records.values()].filter(record => record.kind === 'probe' && record.result && !record.result.error)
  return Object.fromEntries([
    'before_connection_ms', 'connect_ms', 'request_to_headers_ms', 'headers_to_finished_ms',
  ].map(phase => [
    phase,
    percentiles(probes.map(record => record.phases?.[phase]).filter(Number.isFinite)),
  ]))
}

export function summarize(records, navErrors, durationMs) {
  const metrics = {}
  let verifiedBytes = 0
  let transferBytes = 0
  for (const kind of ['document', 'probe', 'transfer']) {
    const entries = [...records.values()].filter(record => record.kind === kind)
    const verified = entries.filter(record => record.result && !record.result.error)
    const failures = entries.map(record => record.result?.error).filter(Boolean).map(resultError)
    const networkFailures = entries.flatMap(record => record.networkErrors ?? []).map(networkError)
    const aggregate = errors => Object.fromEntries(
      [...new Set(errors)].map(error => [error, errors.filter(entry => entry === error).length]),
    )
    metrics[kind] = {
      planned: entries.length,
      browser_requests: entries.reduce((sum, record) => sum + (record.attempts ?? 0), 0),
      verified: verified.length,
      failures: failures.length,
      missing_at_deadline: entries.length - verified.length - failures.length,
      errors: aggregate(failures),
      network_errors: aggregate(networkFailures),
      ...(kind === 'probe' ? { latency: percentiles(verified.map(record => record.result.ms)) } : {}),
    }
    const bytes = verified.reduce((sum, record) => sum + (record.result.bytes ?? 0), 0)
    if (kind === 'transfer') transferBytes = bytes
    verifiedBytes += bytes
  }
  const verifiedAll = Object.values(metrics).every(category => category.verified === category.planned)
  return {
    verified_all: verifiedAll,
    ...metrics,
    navigation_errors: Object.fromEntries([...navErrors].map(([tab, error]) => [tab, networkError(error)])),
    verified_asset_bytes: verifiedBytes,
    verified_transfer_bytes: transferBytes,
    transfer_goodput_mbps: durationMs > 0 ? round(transferBytes * 8 / (durationMs * 1000)) : null,
  }
}

export function measure(tracker, origin, elapsedMs, deadlineReached) {
  const summary = summarize(tracker.records, tracker.navigationErrors, elapsedMs)
  return {
    duration_ms: round(elapsedMs),
    deadline_reached: deadlineReached,
    origin: { ...origin, socket_peers: { ...origin.socket_peers } },
    browser_demand: { ...tracker.demand },
    ...summary,
    ...(!summary.verified_all ? {
      failed_routes: [...tracker.records.values()]
        .filter(record => !record.result || record.result.error)
        .map(record => ({
          tab: record.tab, kind: record.kind, origin: record.origin, slot: record.slot,
          browser_requests: record.attempts ?? 0, browser_finished: record.browserFinished ?? 0,
          browser_failed: record.networkErrors?.length ?? 0, http_status: record.httpStatus,
          origin_started: record.origin_started, origin_finished: record.origin_finished,
          origin_aborted: record.origin_aborted,
          result_error: record.result?.error ? resultError(record.result.error) : undefined,
          network_error: record.networkErrors?.length ? networkError(record.networkErrors.at(-1)) : undefined,
          navigation_error: record.kind === 'document' && tracker.navigationErrors.has(record.tab)
            ? networkError(tracker.navigationErrors.get(record.tab)) : undefined,
        })),
    } : {}),
  }
}

export function filterNetlog(raw, socks, urls) {
  const { constants, events } = raw
  const eventNames = new Map(Object.entries(constants.logEventTypes).map(([name, code]) => [code, name]))
  const phases = new Map(Object.entries(constants.logEventPhase).map(([name, code]) => [code, name]))
  const errors = new Map(Object.entries(constants.netError ?? {}).map(([name, code]) => [code, name]))
  const origins = new Set(urls.map(url => new URL(url).host))
  const counts = new Map()
  const targets = new Map()
  for (const event of events) {
    const type = eventNames.get(event.type)
    if (!/^(TCP_CONNECT(_ATTEMPT)?|SOCKS[45]?_CONNECT(_JOB_CONNECT)?|TRANSPORT_CONNECT_JOB_CONNECT)$/.test(type)) continue
    const phase = phases.get(event.phase) ?? 'UNKNOWN'
    const params = event.params ?? {}
    const address = params.address
    const source = event.source ? `${type}:${event.source.id}` : undefined
    const target = address && address === socks ? 'proxy' : origins.has(address) ? 'fixture' :
      targets.get(source) ?? 'other_or_unspecified'
    if (source && phase === 'PHASE_BEGIN') targets.set(source, target)
    else if (source && phase === 'PHASE_END') targets.delete(source)
    const netError = Number.isInteger(params.net_error) ? params.net_error : null
    const osError = Number.isInteger(params.os_error) ? params.os_error : null
    const errorName = netError === null ? null : errors.get(netError) ?? null
    const key = [type, phase, target, netError, osError].join(':')
    const row = counts.get(key) ?? { type, phase, target, net_error: netError, net_error_name: errorName, os_error: osError, count: 0 }
    row.count++
    counts.set(key, row)
  }
  return { events: [...counts.values()] }
}

export async function readNetlog(path, socks, urls) {
  try {
    return { status: 'captured', ...filterNetlog(JSON.parse(await readFile(path, 'utf8')), socks, urls) }
  } catch {
    return { status: 'inconclusive', events: [], error: 'Chromium did not produce a complete NetLog' }
  }
}

async function runScenario(config, tabs, socks, externalSignal) {
  const mode = socks ? 'socks5' : 'direct'
  const netlog = config.netlogDir ? join(config.netlogDir, `${mode}-${tabs}-tabs.json`) : undefined
  const setup = AbortSignal.any([externalSignal, AbortSignal.timeout(15000)])
  setMaxListeners(0, setup)
  const token = randomUUID()
  const profile = await mkdtemp(join(tmpdir(), 'tailtec-chromium-'))
  const rawNetlog = netlog ? join(profile, 'netlog.json') : undefined
  let origins
  let chromium
  let scenario
  try {
    const tls = config.http2 ? await fixtureCertificate(profile, config.bind, setup) : undefined
    origins = await startOrigins(config, setup, tls)
    const pages = makeWorkload(origins.urls, tabs, config.transferBytes, token)
    const tracker = createTracker(pages, token, config)
    for (const page of pages) {
      origins.routes.set(page.documentPath, {
        origin: page.origin, body: documentBody(page, token, config),
        receipt: tracker.records.get(page.documentPath),
      })
      for (const asset of page.resources) {
        origins.routes.set(asset.path, { ...asset, receipt: tracker.records.get(asset.path) })
      }
    }
    chromium = new Chromium(config.chrome, profile, socks, rawNetlog, tls?.spki)
    chromium.onEvent = tracker.onEvent
    const browserVersion = await chromium.send('Browser.getVersion', {}, setup)
    await Promise.all(pages.map(async page => {
      const { targetId } = await chromium.send('Target.createTarget', { url: 'about:blank' }, setup)
      const { sessionId } = await chromium.send('Target.attachToTarget', { targetId, flatten: true }, setup)
      page.assets = new Set(page.resources.map(asset => asset.path))
      page.sessionId = sessionId
      tracker.sessions.set(sessionId, page)
      await Promise.all([
        chromium.send('Network.enable', {}, setup, sessionId),
        chromium.send('Runtime.enable', {}, setup, sessionId),
        chromium.send('Runtime.addBinding', { name: BINDING }, setup, sessionId),
      ])
    }))

    const cpuBefore = await chromium.cpu(AbortSignal.any([externalSignal, AbortSignal.timeout(1000)]))
    const timeout = AbortSignal.timeout(config.deadlineMs)
    const end = new AbortController()
    const measurement = AbortSignal.any([externalSignal, timeout, end.signal])
    setMaxListeners(0, measurement)
    const started = performance.now()
    const navigations = pages.map(async page => {
      await delay(page.tab * config.tabGapMs, undefined, { signal: measurement })
      const result = await chromium.send('Page.navigate', { url: page.url }, measurement, page.sessionId)
      if (result.errorText) tracker.navigationErrors.set(page.tab, result.errorText)
    })
    // Attach handlers immediately so delayed navigations can be cancelled at the deadline.
    const navigated = Promise.allSettled(navigations)
    const deadline = new Promise(resolve => measurement.addEventListener('abort', resolve, { once: true }))
    await Promise.race([tracker.done, deadline])
    const elapsedMs = performance.now() - started
    chromium.onEvent = undefined
    const measured = measure(tracker, origins.state, elapsedMs, timeout.aborted)
    end.abort()
    await navigated
    externalSignal.throwIfAborted()
    const cpuAfter = await chromium.cpu(AbortSignal.any([externalSignal, AbortSignal.timeout(1000)]))
    const cpuSeconds = cpuBefore && cpuAfter ? [...cpuAfter].reduce(
      (total, [pid, time]) => total + Math.max(0, time - (cpuBefore.get(pid) ?? 0)), 0,
    ) : null
    scenario = {
      mode, tabs, browser: browserVersion.product, controlled_origins: origins.urls,
      netlog,
      ...measured,
      ...(config.attribution ? { probe_stages: probeStages(tracker.records) } : {}),
      ...(config.http2 ? {
        browser_h2_responses: tracker.protocols.h2,
        browser_reused_responses: tracker.protocols.reused,
        http2_verified: measured.origin.tls_h2_connections > 0 &&
          measured.origin.tls_h2_connections === measured.origin.tls_connections &&
          measured.origin.h2_sessions > 0 && measured.origin.h2_requests === measured.origin.requests_started &&
          tracker.protocols.h2 > 0 && tracker.protocols.other === 0,
      } : {}),
      browser_cpu_seconds: cpuSeconds === null ? null : round(cpuSeconds),
      browser_cpu_pct_one_core: cpuSeconds === null ? null : round(cpuSeconds * 100000 / elapsedMs),
    }
  } finally {
    try {
      await chromium?.close()
      if (netlog) {
        const filtered = await readNetlog(rawNetlog, socks, origins?.urls ?? [])
        await writeFile(netlog, JSON.stringify(filtered, null, 2) + '\n', { flag: 'wx', mode: 0o600 })
        if (scenario) scenario.netlog_status = filtered.status
      }
    } finally {
      try {
        await origins?.close()
      } finally {
        await rm(profile, { recursive: true, force: true, maxRetries: 3 })
      }
    }
  }
  return scenario
}

export async function lockEndpoint(endpoint, signal) {
  // The OS releases the loopback listener if the benchmark process exits unexpectedly.
  // Identical proxy endpoints use the same lock across independent invocations.
  const port = 49152 + (createHash('sha256').update(endpoint).digest().readUInt16BE() % 16384)
  const lock = createTcpServer(socket => socket.destroy())
  try {
    lock.listen(port, '127.0.0.1')
    await once(lock, 'listening', { signal })
  } catch (error) {
    lock.close()
    if (error.code === 'EADDRINUSE') throw new Error(`Benchmark lock for ${endpoint} is busy on loopback port ${port}`)
    throw error
  }
  return () => new Promise(resolve => lock.close(resolve))
}

async function main() {
  const config = parseConfig(process.argv.slice(2))
  if (config.help) {
    process.stdout.write(HELP)
    return
  }
  config.chrome ??= findChromium()
  const stop = new AbortController()
  const interrupt = () => stop.abort(new Error('Benchmark interrupted'))
  process.on('SIGINT', interrupt)
  process.on('SIGTERM', interrupt)
  let unlock
  const scenarios = []
  const output = {
    config,
    protocol: config.http2 ? 'HTTP/2 GET over TLS with connection reuse' : 'HTTP/1.1 GET with Connection: close',
    workload: config.http2 ? 'Controlled multi-origin HTTP/2 fixture in actual Chromium tabs.' :
      'Controlled multi-origin HTTP/1.1 fixture in actual Chromium tabs.',
    metrics: {
      origin: 'Open TCP sockets include speculative connections; inflight requests count controlled documents and assets.',
      browser_demand: 'CDP request start through completion or failure, including queued HTTP requests.',
      transfer_goodput: 'Verified bulk response bytes divided by full scenario elapsed time.',
      probe_latency: 'Fetch start through body verification, nearest-rank percentiles on successful probes.',
      ...(config.attribution ? {
        probe_stages: 'CDP phase percentiles for verified probes with a complete timing sample. Connect includes SOCKS and TLS when applicable and excludes reused connections.',
      } : {}),
      browser_cpu: 'Chromium CPU time across processes present at the final sample.',
    },
    scenarios,
    comparison: [],
  }
  try {
    if (config.socks) unlock = await lockEndpoint(config.socks, stop.signal)
    if (config.netlogDir) await mkdir(config.netlogDir, { mode: 0o700 })
    for (const socks of config.socks ? [undefined, config.socks] : [undefined]) {
      for (const tabs of config.tabs) {
        stop.signal.throwIfAborted()
        process.stderr.write(`Chromium ${socks ? 'SOCKS5' : 'direct'}, ${tabs} tab(s)\n`)
        const scenario = await runScenario(config, tabs, socks, stop.signal)
        scenarios.push(scenario)
        if (!socks && !scenario.verified_all) process.exitCode = 1
        if (config.http2 && !scenario.http2_verified) process.exitCode = 1
        if (scenario.netlog_status === 'inconclusive') process.exitCode = 1
        if (socks) {
          const baseline = scenarios.find(run => run.mode === 'direct' && run.tabs === tabs)
          output.comparison.push({
            tabs,
            direct_browser_peak_outstanding_requests: baseline.browser_demand.peak_outstanding_requests,
            socks5_browser_peak_outstanding_requests: scenario.browser_demand.peak_outstanding_requests,
            direct_peak_open_sockets: baseline.origin.peak_open_sockets,
            socks5_delivered_peak_open_sockets: scenario.origin.peak_open_sockets,
            direct_peak_inflight_requests: baseline.origin.peak_inflight_requests,
            socks5_delivered_peak_inflight_requests: scenario.origin.peak_inflight_requests,
          })
        }
      }
    }
  } catch (error) {
    output.error = error.message
    process.exitCode = 1
  } finally {
    await unlock?.()
    process.removeListener('SIGINT', interrupt)
    process.removeListener('SIGTERM', interrupt)
    process.stdout.write(JSON.stringify(output, null, 2) + '\n')
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(error => {
    process.stderr.write(error.message + '\n')
    process.exitCode = 1
  })
}
