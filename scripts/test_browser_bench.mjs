import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { once } from 'node:events'
import { mkdtemp, readdir, rm } from 'node:fs/promises'
import { createSecureServer } from 'node:http2'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import {
  Chromium, createTracker, filterNetlog, findChromium, fixtureCertificate, makeWorkload,
  measure, parseConfig, payload, percentiles, probeStages, readNetlog, summarize,
} from './browser-bench.mjs'

test('parses a direct localhost run and a LAN SOCKS5 run', () => {
  const direct = parseConfig(['--bind', '127.0.0.1', '--tabs', '1,3'])
  assert.equal(direct.socks, undefined)
  assert.deepEqual(direct.tabs, [1, 3])
  assert.equal(direct.http2, undefined)
  assert.equal(direct.attribution, undefined)
  const https = parseConfig(['--bind', '127.0.0.1', '--http2', '--attribution'])
  assert.equal(https.http2, true)
  assert.equal(https.attribution, true)
  const socks = parseConfig(['--bind', '192.0.2.10', '--socks', '192.0.2.11:1080'])
  assert.equal(socks.socks, '192.0.2.11:1080')
  assert.deepEqual(socks.tabs, [1, 2, 4, 8])
  assert.throws(() => parseConfig(['--bind', '127.0.0.1', '--socks', '192.0.2.11:1080']), /LAN/)
  assert.throws(() => parseConfig(['--bind', '127.0.0.1', '--tabs', '2,1']), /ascending/)
})

test('spreads separate documents and deterministic resource loads across four ports', () => {
  const origins = [1, 2, 3, 4].map(port => 'http://192.0.2.10:' + port)
  const plans = makeWorkload(origins, 8, 192 * 1024, 'fixture')
  const paths = plans.flatMap(plan => [plan.documentPath, ...plan.resources.map(resource => resource.path)])
  assert.equal(new Set(paths).size, 64)
  for (const plan of plans) {
    assert.equal(new URL(plan.url).origin, origins[plan.tab % origins.length])
    assert.equal(new Set(plan.resources.map(resource => resource.origin)).size, 4)
    assert.equal(plan.resources.filter(resource => resource.kind === 'probe').length, 3)
    assert.equal(plan.resources.filter(resource => resource.kind === 'transfer').length, 4)
  }
  assert.deepEqual([...payload(5, 249)], [249, 250, 0, 1, 2])
})

test('tracks outstanding CDP demand separately from verification and network failures', () => {
  const [plan] = makeWorkload(['http://192.0.2.10:1', 'http://192.0.2.10:2'], 1, 65536, 'fixture')
  const tracker = createTracker([plan], 'fixture')
  const sessionId = 'first'
  const [probe, transfer] = plan.resources
  tracker.sessions.set(sessionId, { ...plan, assets: new Set(plan.resources.map(resource => resource.path)) })
  const event = (method, params) => tracker.onEvent({ method, params, sessionId })
  const clientResult = result => event('Runtime.bindingCalled', {
    name: 'tailtecBenchReport', payload: JSON.stringify(result),
  })
  event('Runtime.executionContextsCleared')
  event('Network.requestWillBeSent', { requestId: 'D', request: { url: plan.url } })
  event('Network.requestWillBeSent', { requestId: 'P', request: { url: probe.url } })
  event('Network.requestWillBeSent', { requestId: 'T', request: { url: transfer.url } })
  event('Network.responseReceived', { requestId: 'T', response: { status: 200 } })
  event('Network.requestWillBeSent', { requestId: 'X', request: { url: plan.url + '-outside' } })
  event('Network.loadingFinished', { requestId: 'D' })
  event('Network.loadingFinished', { requestId: 'P' })
  event('Network.loadingFailed', { requestId: 'T', errorText: 'net::ERR_SOCKS_CONNECTION_FAILED' })
  clientResult({ kind: 'document', marker: 'fixture:0' })
  clientResult({ kind: 'asset', path: probe.path, ms: 27, bytes: 1024 })
  clientResult({ kind: 'asset', path: transfer.path, ms: 15, error: 'fetch_failed' })
  assert.deepEqual(tracker.demand, { active_requests: 0, peak_outstanding_requests: 3 })
  const summary = summarize(tracker.records, tracker.navigationErrors, 100)
  assert.equal(summary.verified_all, false)
  assert.equal(summary.document.verified, 1)
  assert.equal(summary.probe.verified, 1)
  assert.equal(summary.transfer.failures, 1)
  assert.equal(summary.transfer.missing_at_deadline, 3)
  assert.equal(summary.transfer.network_errors['net::ERR_SOCKS_CONNECTION_FAILED'], 1)
  assert.equal(summary.verified_asset_bytes, 1024)
  assert.equal(summary.transfer_goodput_mbps, 0)
  assert.deepEqual(summary.probe.latency, { count: 1, p50_ms: 27, p95_ms: 27 })
  const receipt = tracker.records.get(transfer.path)
  receipt.origin_started++
  receipt.origin_aborted++
  const recorded = measure(tracker, { socket_peers: {} }, 100, false)
  assert.deepEqual(recorded.failed_routes[0], {
    tab: 0, kind: 'transfer', origin: transfer.origin, slot: 1,
    browser_requests: 1, browser_finished: 0, browser_failed: 1, http_status: 200,
    origin_started: 1, origin_finished: 0, origin_aborted: 1,
    result_error: 'fetch_failed',
    network_error: 'net::ERR_SOCKS_CONNECTION_FAILED',
    navigation_error: undefined,
  })
  assert.equal(recorded.failed_routes.length, 6)
  assert.equal(JSON.stringify(recorded.failed_routes).includes('/fixture/'), false)
  assert.equal(recorded.failed_routes[1].browser_requests, 0)
  assert.equal(recorded.failed_routes[1].result_error, undefined)
})

test('isolates repeated request IDs across tabs and filters every failure emitted by the benchmark', () => {
  const token = 'private-marker'
  const origins = ['http://192.0.2.10:1', 'http://192.0.2.10:2']
  const pages = makeWorkload(origins, 2, 32768, token)
  const tracker = createTracker(pages, token)
  for (const page of pages) {
    tracker.sessions.set(String(page.tab), { ...page, assets: new Set(page.resources.map(resource => resource.path)) })
  }
  const event = (tab, method, params) => tracker.onEvent({ sessionId: String(tab), method, params })
  const requestId = 'reused'
  const transfer = pages[0].resources[1]
  const probe = pages[1].resources[0]
  event(0, 'Network.requestWillBeSent', { requestId, request: { url: transfer.url } })
  event(1, 'Network.requestWillBeSent', { requestId, request: { url: probe.url } })
  assert.equal(tracker.demand.active_requests, 2)
  event(0, 'Network.loadingFailed', { requestId, errorText: 'net::ERR_CONNECTION_RESET' })
  event(0, 'Network.requestWillBeSent', { requestId, request: { url: transfer.url } })
  event(0, 'Network.responseReceived', { requestId, response: { status: 503 } })
  event(1, 'Network.responseReceived', { requestId, response: { status: probe.url } })
  event(1, 'Network.loadingFailed', { requestId, errorText: 'net::ERR_PRIVATE_MARKER' })
  event(0, 'Network.loadingFinished', { requestId })
  for (const [tab, asset, error] of [[0, transfer, 'http_error'], [1, probe, probe.url]]) {
    event(tab, 'Runtime.bindingCalled', {
      name: 'tailtecBenchReport',
      payload: JSON.stringify({ kind: 'asset', path: asset.path, error }),
    })
  }
  tracker.navigationErrors.set(1, pages[1].url)
  const report = measure(tracker, { socket_peers: {} }, 100, false)
  assert.equal(report.verified_all, false)
  assert.deepEqual(report.browser_demand, { active_requests: 0, peak_outstanding_requests: 2 })
  assert.deepEqual(report.transfer.network_errors, { 'net::ERR_CONNECTION_RESET': 1 })
  assert.deepEqual(report.probe.network_errors, { other: 1 })
  assert.deepEqual(report.probe.errors, { other: 1 })
  assert.deepEqual(report.navigation_errors, { 1: 'other' })
  const transferRow = report.failed_routes.find(row => row.tab === 0 && row.slot === 1)
  const probeRow = report.failed_routes.find(row => row.tab === 1 && row.slot === 0)
  assert.deepEqual(transferRow, {
    tab: 0, kind: 'transfer', origin: 0, slot: 1, browser_requests: 2, browser_finished: 1,
    browser_failed: 1, http_status: 503, origin_started: 0, origin_finished: 0, origin_aborted: 0,
    result_error: 'http_error', network_error: 'net::ERR_CONNECTION_RESET', navigation_error: undefined,
  })
  assert.equal(probeRow.browser_requests, 1)
  assert.equal(probeRow.browser_failed, 1)
  assert.equal(probeRow.browser_finished, 0)
  assert.equal(probeRow.http_status, undefined)
  assert.equal(probeRow.result_error, 'other')
  assert.equal(probeRow.network_error, 'other')
  assert.doesNotMatch(JSON.stringify(report), /http:\/\/|private.marker/i)
})

test('calculates nearest-rank latency percentiles with empty and unsorted samples', () => {
  assert.deepEqual(percentiles([]), { count: 0, p50_ms: null, p95_ms: null })
  assert.deepEqual(percentiles([100, 30, 10, 5]), { count: 4, p50_ms: 10, p95_ms: 100 })
})

test('uses complete verified probes to summarize network phases and counts reused HTTP/2 responses', () => {
  const [plan] = makeWorkload(['https://192.0.2.10:1', 'https://192.0.2.10:2'], 1, 65536, 'fixture')
  const tracker = createTracker([plan], 'fixture', { http2: true, attribution: true })
  const sessionId = 'first'
  tracker.sessions.set(sessionId, { ...plan, assets: new Set(plan.resources.map(resource => resource.path)) })
  const event = (method, params) => tracker.onEvent({ method, params, sessionId })
  const probes = plan.resources.filter(resource => resource.kind === 'probe')
  for (const [index, probe] of probes.entries()) {
    const reused = index === 1
    const requestId = String(index)
    event('Network.requestWillBeSent', { requestId, timestamp: 10, request: { url: probe.url } })
    event('Network.responseReceived', { requestId, response: {
      protocol: 'h2', connectionReused: reused,
      timing: { requestTime: 10.010, connectStart: reused ? -1 : 5, connectEnd: reused ? -1 : 25,
        sendStart: 26, receiveHeadersEnd: 50 },
    } })
    event('Network.loadingFinished', { requestId, timestamp: 10.070 })
    if (index === 2) continue
    event('Runtime.bindingCalled', {
      name: 'tailtecBenchReport',
      payload: JSON.stringify({ kind: 'asset', path: probe.path, ms: 70, bytes: 1024 }),
    })
  }
  assert.deepEqual(tracker.protocols, { h2: 3, other: 0, reused: 1 })
  assert.deepEqual(probeStages(tracker.records), {
    before_connection_ms: { count: 2, p50_ms: 15, p95_ms: 36 },
    connect_ms: { count: 1, p50_ms: 20, p95_ms: 20 },
    request_to_headers_ms: { count: 2, p50_ms: 24, p95_ms: 24 },
    headers_to_finished_ms: { count: 2, p50_ms: 10, p95_ms: 10 },
  })
})

test('freezes browser verification and origin counters at the measurement deadline', () => {
  const [plan] = makeWorkload(['http://192.0.2.10:1', 'http://192.0.2.10:2'], 1, 65536, 'fixture')
  const tracker = createTracker([plan], 'fixture')
  const origin = { peak_open_sockets: 1, socket_peers: { '192.0.2.8': 1 } }
  const snapshot = measure(tracker, origin, 1000, true)
  tracker.records.get(plan.documentPath).result = { kind: 'document', marker: 'fixture:0' }
  tracker.navigationErrors.set(0, 'late navigation error')
  tracker.demand.active_requests = 2
  origin.peak_open_sockets = 2
  origin.socket_peers['192.0.2.8']++
  assert.equal(snapshot.deadline_reached, true)
  assert.equal(snapshot.document.verified, 0)
  assert.equal(snapshot.document.missing_at_deadline, 1)
  assert.equal(snapshot.failed_routes[0].kind, 'document')
  assert.equal(snapshot.failed_routes[0].navigation_error, undefined)
  assert.deepEqual(snapshot.navigation_errors, {})
  assert.equal(snapshot.browser_demand.active_requests, 0)
  assert.deepEqual(snapshot.origin, { peak_open_sockets: 1, socket_peers: { '192.0.2.8': 1 } })
})

test('keeps connection errors but drops raw NetLog parameters and destinations', () => {
  const raw = {
    constants: {
      logEventTypes: { TCP_CONNECT_ATTEMPT: 1, URL_REQUEST: 2 },
      logEventPhase: { PHASE_END: 2 },
      netError: { ERR_CONNECTION_REFUSED: -102 },
    },
    events: [
      { type: 1, phase: 2, params: { address: '192.0.2.1:1080', net_error: -102, os_error: 61, url: 'ignored-secret' } },
      { type: 2, phase: 2, params: { url: 'ignored-secret' } },
    ],
  }
  assert.deepEqual(filterNetlog(raw, '192.0.2.1:1080', ['http://192.0.2.2:9000']), {
    events: [{ type: 'TCP_CONNECT_ATTEMPT', phase: 'PHASE_END', target: 'proxy',
      net_error: -102, net_error_name: 'ERR_CONNECTION_REFUSED', os_error: 61, count: 1 }],
  })
})

test('declares a requested capture inconclusive when Chromium did not write it', async () => {
  const capture = await readNetlog('/dev/null/netlog.json', undefined, [])
  assert.equal(capture.status, 'inconclusive')
  assert.deepEqual(capture.events, [])
})

const runBrowserIntegration = process.env.TAILTEC_BROWSER_INTEGRATION === '1'

test('Chromium verifies identical bytes over HTTP/1.1 and ALPN h2, and removes temporary profiles', {
  skip: !runBrowserIntegration,
  timeout: 45_000,
}, async () => {
  const directory = await mkdtemp(join(tmpdir(), 'tailtec-browser-test-'))
  try {
    const script = fileURLToPath(new URL('./browser-bench.mjs', import.meta.url))
    const run = async flags => {
      const { stdout } = await promisify(execFile)(process.execPath, [
        script, '--bind', '127.0.0.1', '--tabs', '1', '--transfer-kib', '16', ...flags,
      ], { env: { ...process.env, TMPDIR: directory }, timeout: 20_000 })
      assert.deepEqual(await readdir(directory), [])
      return JSON.parse(stdout).scenarios[0]
    }
    const http1 = await run([])
    const h2 = await run(['--http2', '--attribution'])
    assert.equal(http1.verified_all, true)
    assert.equal(http1.failed_routes, undefined)
    assert.equal(http1.probe_stages, undefined)
    assert.equal(http1.origin.tls_connections, undefined)
    assert.equal(h2.verified_all, true)
    assert.equal(h2.http2_verified, true)
    assert.equal(h2.origin.tls_h2_connections, h2.origin.tls_connections)
    assert.ok(h2.origin.h2_sessions > 0)
    assert.equal(h2.origin.h2_requests, 8)
    assert.equal(h2.browser_h2_responses, 8)
    assert.ok(h2.browser_reused_responses > 0)
    assert.equal(h2.verified_asset_bytes, http1.verified_asset_bytes)
    assert.equal(h2.verified_transfer_bytes, http1.verified_transfer_bytes)
    assert.equal(h2.probe_stages.request_to_headers_ms.count, 3)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('Chromium trusts only the ephemeral fixture certificate and removes certificate files', {
  skip: !runBrowserIntegration,
  timeout: 25_000,
}, async () => {
  const profile = await mkdtemp(join(tmpdir(), 'tailtec-pin-test-'))
  const signal = AbortSignal.timeout(20_000)
  const servers = []
  const sessions = new Set()
  let chrome
  try {
    const pinned = await fixtureCertificate(profile, '127.0.0.1', signal)
    const other = await fixtureCertificate(profile, '127.0.0.1', signal)
    assert.notEqual(pinned.spki, other.spki)
    assert.deepEqual(await readdir(profile), [])
    const serve = async ({ cert, key }) => {
      const server = createSecureServer({ cert, key })
      server.on('stream', stream => {
        stream.respond({ ':status': 200, 'content-type': 'text/plain' })
        stream.end('fixture')
      })
      server.on('session', session => {
        sessions.add(session)
        session.once('close', () => sessions.delete(session))
      })
      servers.push(server)
      server.listen(0, '127.0.0.1')
      await once(server, 'listening', { signal })
      return `https://127.0.0.1:${server.address().port}`
    }
    const [trusted, rejected] = await Promise.all([serve(pinned), serve(other)])
    chrome = new Chromium(findChromium(), profile, undefined, undefined, pinned.spki)
    const { targetId } = await chrome.send('Target.createTarget', { url: 'about:blank' }, signal)
    const { sessionId } = await chrome.send('Target.attachToTarget', { targetId, flatten: true }, signal)
    const navigate = url => chrome.send('Page.navigate', { url }, signal, sessionId)
    assert.equal((await navigate(trusted)).errorText, undefined)
    assert.match((await navigate(rejected)).errorText, /ERR_CERT_AUTHORITY_INVALID/)
  } finally {
    try {
      await chrome?.close()
      for (const session of sessions) session.destroy()
      await Promise.all(servers.map(server => new Promise(resolve => server.close(resolve))))
    } finally {
      await rm(profile, { recursive: true, force: true })
    }
  }
})
