#!/usr/bin/env node
import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { isIPv4 } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { parseArgs } from 'node:util'
import { lockEndpoint, parseSocks, payload, percentiles } from './browser-bench.mjs'

const defaultExecutable = '/Applications/Firefox.app/Contents/MacOS/firefox'
const bulkBytes = 1024 * 1024
const probeBytes = 1024
const help = `Usage: node scripts/firefox-bench.mjs [--bind MAC_IPV4]
       [--socks ESP_IPV4:PORT --expect-peer ESP_LAN_IPV4]
       [--firefox PATH] [--deadline-ms MS]

Runs one and eight headless Firefox tabs against a controlled HTTP origin on macOS.
Without --socks, the origin binds to 127.0.0.1 by default.
With --socks, supply the Mac's LAN IPv4 and the proxy's origin-side IPv4.
The executable defaults to FIREFOX_BIN or ${defaultExecutable}.
Each scenario uses a fresh temporary profile and reports JSON results.
The deadline range is 1000–180000 ms (default: 30000 direct, 120000 SOCKS5).
`

const { values } = parseArgs({
  options: {
    help: { type: 'boolean' },
    bind: { type: 'string', default: '127.0.0.1' },
    socks: { type: 'string' },
    'expect-peer': { type: 'string' },
    firefox: { type: 'string' },
    'deadline-ms': { type: 'string' },
  },
})
if (values.help) {
  await new Promise(resolve => process.stdout.write(help, resolve))
  process.exit(0)
}
const executable = values.firefox ?? process.env.FIREFOX_BIN ?? defaultExecutable
const bind = values.bind
const socks = values.socks === undefined ? undefined : parseSocks(values.socks)
const expectedPeer = values['expect-peer'] ?? bind
const deadline = Number(values['deadline-ms'] ?? (socks ? 120_000 : 30_000))
if (!Number.isInteger(deadline) || deadline < 1000 || deadline > 180_000) {
  throw new Error('--deadline-ms must be an integer from 1000 to 180000')
}
if (!isIPv4(bind) || bind === '0.0.0.0' || !isIPv4(expectedPeer)) {
  throw new Error('Supply explicit IPv4 addresses for --bind and --expect-peer')
}
if (socks && (!values['expect-peer'] || bind.startsWith('127.'))) {
  throw new Error('--socks requires a LAN --bind and the origin-side --expect-peer')
}
if (socks && expectedPeer === bind) {
  throw new Error('--expect-peer must differ from --bind in SOCKS5 mode')
}

async function startOrigin(tabs) {
  const requests = []
  const tcpPeers = {}
  let activeTransfers = 0
  let peakTransfers = 0
  const bodyByTab = Array.from({ length: tabs }, (_, index) => payload(bulkBytes, index))
  const probe = payload(probeBytes, 250)
  const server = createServer((request, response) => {
    const route = /^\/(page|transfer|probe)\/(\d+)$/.exec(request.url)
    const tab = Number(route?.[2])
    if (request.method !== 'GET' || !route || !bodyByTab[tab]) {
      response.writeHead(404).end()
      return
    }
    const kind = route[1]
    const body = kind === 'page'
      ? Buffer.from('<!doctype html><meta charset="utf-8"><title>Tailtec Firefox smoke</title><link rel="icon" href="data:,"><main>Tailtec controlled origin</main>')
      : kind === 'probe' ? probe : bodyByTab[tab]
    const receipt = { kind, tab, peer: request.socket.remoteAddress, bytes: body.length, finished: false }
    requests.push(receipt)
    if (kind === 'transfer') peakTransfers = Math.max(peakTransfers, ++activeTransfers)
    response.once('close', () => {
      receipt.finished = response.writableFinished
      if (kind === 'transfer') activeTransfers--
    })
    response.writeHead(200, {
      'Content-Type': kind === 'page' ? 'text/html; charset=utf-8' : 'application/octet-stream',
      'Cache-Control': 'no-store',
      'Content-Length': body.length,
      Connection: 'close',
    }).end(body)
  })
  server.on('connection', socket => {
    const peer = socket.remoteAddress
    tcpPeers[peer] = (tcpPeers[peer] ?? 0) + 1
    socket.setTimeout(deadline, () => socket.destroy())
  })
  server.listen(0, bind)
  await once(server, 'listening')
  return {
    url: 'http://' + bind + ':' + server.address().port,
    requests, tcpPeers, peak: () => peakTransfers,
    close() {
      server.closeAllConnections()
      return new Promise(resolve => server.close(resolve))
    },
  }
}

function bidi(socket, signal) {
  let id = 0
  const pending = new Map()
  const fail = error => {
    for (const handle of pending.values()) handle.reject(error)
    pending.clear()
  }
  socket.addEventListener('close', () => fail(new Error('Firefox BiDi disconnected')))
  socket.addEventListener('message', ({ data }) => {
    const reply = JSON.parse(data)
    const handle = pending.get(reply.id)
    if (!handle) return
    pending.delete(reply.id)
    if (reply.type === 'error') handle.reject(new Error(handle.method + ': ' + reply.message))
    else handle.resolve(reply.result)
  })
  signal.addEventListener('abort', () => fail(signal.reason), { once: true })
  return (method, params = {}) => new Promise((resolve, reject) => {
    signal.throwIfAborted()
    const command = { id: ++id, method, params }
    pending.set(command.id, { method, resolve, reject })
    socket.send(JSON.stringify(command))
  })
}

async function launch(profile, origin, parentSignal) {
  const signal = AbortSignal.any([parentSignal, AbortSignal.timeout(deadline)])
  const allowedPort = socks ? socks.split(':')[1] : new URL(origin).port
  const localOnly = socks ? socks.startsWith('127.') : bind.startsWith('127.')
  const sandbox = '(version 1)(allow default)(deny network-outbound (remote ip))' +
    '(allow network-outbound (remote ip "localhost:*")' +
    (localOnly ? '' : '(remote tcp "*:' + allowedPort + '")') + ')'
  const pac = 'function FindProxyForURL(url, host) { return url.startsWith(' + JSON.stringify(origin + '/') +
    ') ? ' + JSON.stringify(socks ? 'SOCKS5 ' + socks : 'DIRECT') + ' : "PROXY 127.0.0.1:1"; }'
  const prefs = {
    'browser.shell.checkDefaultBrowser': false,
    'browser.cache.disk.enable': false,
    'browser.cache.memory.enable': false,
    'browser.startup.homepage_override.mstone': 'ignore',
    'dom.serviceWorkers.enabled': false,
    'network.captive-portal-service.enabled': false,
    'network.connectivity-service.enabled': false,
    'network.trr.mode': 5,
    'network.proxy.type': 2,
    'network.proxy.no_proxies_on': '',
    'network.proxy.autoconfig_url': 'data:application/x-ns-proxy-autoconfig,' + encodeURIComponent(pac),
    'network.proxy.socks_remote_dns': true,
    'network.proxy.socks5_remote_dns': true,
    'network.proxy.failover_direct': false,
  }
  const env = {
    ...process.env,
    MOZ_APP_DATA: join(profile, 'app-data'),
    MOZ_LOCAL_APP_DATA: join(profile, 'local-app-data'),
    MOZ_CRASHREPORTER_DISABLE: '1',
    // macOS forbids Firefox's content processes from applying a second Seatbelt policy.
    MOZ_DISABLE_CONTENT_SANDBOX: '1',
  }
  // Firefox handles inherited profile restart and reset settings before --profile.
  delete env.XRE_PROFILE_PATH
  delete env.XRE_PROFILE_LOCAL_PATH
  delete env.SELECTABLE_PROFILE_RESET_PATH
  delete env.SELECTABLE_PROFILE_RESET_STORE_ID
  await mkdir(env.MOZ_APP_DATA)
  await mkdir(env.MOZ_LOCAL_APP_DATA)
  await writeFile(join(profile, 'user.js'), Object.entries(prefs)
    .map(([key, value]) => 'user_pref(' + JSON.stringify(key) + ', ' + JSON.stringify(value) + ');').join('\n'))
  signal.throwIfAborted()

  const child = spawn('/usr/bin/sandbox-exec', ['-p', sandbox, executable,
    '--headless', '--no-remote', '--new-instance', '--profile', profile,
    '--remote-debugging-port', '0', 'about:blank'], {
    env,
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let socket
  let log = ''
  const exited = new Promise(resolve => child.once('close', resolve))
  const close = async () => {
    socket?.close()
    for (const termination of ['SIGTERM', 'SIGKILL']) {
      if (!child.pid) break
      try {
        process.kill(-child.pid, termination)
      } catch (error) {
        if (error.code !== 'ESRCH') throw error
      }
      await Promise.race([exited, delay(600)])
    }
  }
  try {
    const port = await new Promise((resolve, reject) => {
      const readLog = chunk => {
        log = (log + chunk).slice(-4096)
        const match = /WebDriver BiDi listening on ws:\/\/127\.0\.0\.1:(\d+)/.exec(log)
        if (match) resolve(match[1])
      }
      child.stdout.on('data', readLog)
      child.stderr.on('data', readLog)
      child.once('error', reject)
      child.once('close', code => reject(new Error('Firefox exited (' + code + ') ' + log.trim())))
      signal.addEventListener('abort', () => reject(signal.reason), { once: true })
    })
    socket = new WebSocket('ws://127.0.0.1:' + port + '/session')
    await once(socket, 'open', { signal })
    return { send: bidi(socket, signal), close }
  } catch (error) {
    await close()
    throw error
  }
}

function exercise(tab) {
  const read = async (kind, bytes, seed) => {
    const start = performance.now()
    const response = await fetch('/' + kind + '/' + tab, { cache: 'no-store' })
    if (!response.ok) throw new Error(kind + ' returned HTTP ' + response.status)
    const data = new Uint8Array(await response.arrayBuffer())
    if (data.length !== bytes) throw new Error(kind + ' length mismatch')
    for (let index = 0; index < data.length; index++) {
      if (data[index] !== (seed + index) % 251) throw new Error(kind + ' content mismatch')
    }
    return { bytes: data.length, ms: performance.now() - start }
  }
  if (document.querySelector('main')?.textContent !== 'Tailtec controlled origin') throw new Error('Missing fixture document ' + location.href + ' ' + document.contentType + ' ' + document.body?.innerText.slice(0, 100))
  return Promise.all([read('transfer', 1024 * 1024, tab), read('probe', 1024, 250)])
}

async function run(tabs, signal) {
  const profile = await mkdtemp(join(tmpdir(), 'tailtec-firefox-'))
  let origin
  let firefox
  try {
    origin = await startOrigin(tabs)
    firefox = await launch(profile, origin.url, signal)
    const { capabilities } = await firefox.send('session.new', { capabilities: {} })
    const { contexts: initial } = await firefox.send('browsingContext.getTree', { maxDepth: 0 })
    const contexts = await Promise.all(Array.from({ length: tabs }, () =>
      firefox.send('browsingContext.create', { type: 'tab', background: true })))
    await Promise.all(initial.map(({ context }) => firefox.send('browsingContext.close', { context })))
    const { contexts: open } = await firefox.send('browsingContext.getTree', { maxDepth: 0 })
    if (open.length !== tabs || !contexts.every(({ context }) => open.some(entry => entry.context === context))) {
      throw new Error('Firefox did not open the requested top-level tabs')
    }
    const started = performance.now()
    const pages = await Promise.allSettled(contexts.map(async ({ context }, tab) => {
      const url = origin.url + '/page/' + tab
      await firefox.send('browsingContext.navigate', { context, url, wait: 'complete' })
      for (let attempt = 0; attempt < 20; attempt++) {
        const status = await firefox.send('script.evaluate', {
          target: { context }, expression: 'location.href', awaitPromise: false,
        })
        if (status.result?.value === url) break
        await delay(50)
      }
      const evaluated = await firefox.send('script.evaluate', {
        target: { context },
        expression: '(' + exercise.toString() + ')(' + tab + ').then(JSON.stringify)',
        awaitPromise: true,
      })
      if (evaluated.type === 'exception') {
        throw new Error(evaluated.exceptionDetails.text)
      }
      const [transfer, probe] = JSON.parse(evaluated.result.value)
      return { tab, transfer, probe }
    }))
    const elapsed = performance.now() - started
    const verified = pages.filter(page => page.status === 'fulfilled').map(page => page.value)
    const received = verified.reduce((bytes, page) => bytes + page.transfer.bytes, 0)
    const originVerified = ['page', 'transfer', 'probe'].every(kind => {
      const receipts = origin.requests.filter(request => request.kind === kind)
      return receipts.length === tabs && new Set(receipts.map(request => request.tab)).size === tabs &&
        receipts.every(request => request.peer === expectedPeer && request.finished &&
          (kind === 'page' || request.bytes === (kind === 'transfer' ? bulkBytes : probeBytes)))
    })
    return {
      browser: capabilities.browserName + ' ' + capabilities.browserVersion,
      mode: socks ? 'socks5' : 'direct',
      tabs, open_tabs: open.length,
      verified: verified.length === tabs && originVerified &&
        Object.keys(origin.tcpPeers).length === 1 && origin.tcpPeers[expectedPeer] > 0,
      expected_bulk_bytes: tabs * bulkBytes, verified_bulk_bytes: received,
      elapsed_ms: Number(elapsed.toFixed(2)), bulk_mbps: Number((received * 8 / elapsed / 1000).toFixed(3)),
      probe_latency: percentiles(verified.map(page => page.probe.ms)),
      origin: { endpoint: origin.url, expected_peer: expectedPeer,
        tcp_peers: origin.tcpPeers, verified: originVerified, peak_inflight_transfers: origin.peak(),
        requests: origin.requests },
      pages: pages.map((page, tab) => page.status === 'fulfilled' ? page.value : { tab, error: page.reason.message }),
    }
  } finally {
    try {
      await firefox?.close()
    } finally {
      await origin?.close()
      await rm(profile, { recursive: true, force: true, maxRetries: 3 })
    }
  }
}

const stop = new AbortController()
const interrupt = () => stop.abort(new Error('Firefox smoke interrupted'))
process.on('SIGINT', interrupt)
process.on('SIGTERM', interrupt)
const scenarios = []
let unlock
try {
  if (socks) unlock = await lockEndpoint(socks, stop.signal)
  for (const tabs of [1, 8]) {
    stop.signal.throwIfAborted()
    scenarios.push(await run(tabs, stop.signal))
  }
  if (scenarios.some(scenario => !scenario.verified)) process.exitCode = 1
} finally {
  await unlock?.()
  console.log(JSON.stringify({ deadline_ms: deadline, scenarios }, null, 2))
}
