import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createSmokeObserver, openPage } from './browser-smoke.mjs'

const url = 'https://example.test/page?token=private-query#private-fragment'
const ready = { result: { value: { ready: true, protocol: 'https:', chars: 120 } } }

function fakeChrome(observer, { navigate, evaluate = () => ready } = {}) {
  const methods = []
  return {
    methods,
    async send(method, params, signal, sessionId) {
      methods.push(method)
      switch (method) {
        case 'Target.createTarget': return { targetId: 'target' }
        case 'Target.attachToTarget': return { sessionId: 'session' }
        case 'Network.enable': return {}
        case 'Page.navigate': return navigate()
        case 'Runtime.evaluate': return evaluate()
        default: assert.fail(`Unexpected command ${method}`)
      }
    },
    emit(method, params, sessionId = 'session') {
      observer.onEvent({ method: `Network.${method}`, params, sessionId })
    },
  }
}

const navigation = { loaderId: 'loader', frameId: 'main-frame' }
const document = { ...navigation, requestId: 'private-main-request', type: 'Document' }
const response = { status: 200, protocol: 'h2', securityState: 'secure' }

test('verifies a Document response that arrives before the navigation reply', async () => {
  const observer = createSmokeObserver()
  const chrome = fakeChrome(observer, { navigate: () => {
    chrome.emit('responseReceived', { ...document, response })
    return navigation
  } })
  const page = await openPage(chrome, url, new AbortController().signal, 1, observer)
  assert.equal(page.verified, true)
  assert.equal(page.http_status, 200)
  assert.equal(page.body_text_chars, 120)
  assert.equal(page.diagnostics, undefined)
  assert.deepEqual(chrome.methods, [
    'Target.createTarget', 'Target.attachToTarget', 'Network.enable', 'Page.navigate', 'Runtime.evaluate',
  ])
})

test('verifies a Document response that arrives after the navigation reply', async () => {
  const observer = createSmokeObserver()
  let evaluations = 0
  const chrome = fakeChrome(observer, {
    navigate: () => navigation,
    evaluate: () => {
      if (++evaluations === 1) chrome.emit('responseReceived', { ...document, response })
      return ready
    },
  })
  const page = await openPage(chrome, url, new AbortController().signal, 1, observer)
  assert.equal(page.verified, true)
  assert.equal(evaluations, 2)
})

test('reports a redirected main document while a navigation reply is pending', async () => {
  const observer = createSmokeObserver()
  const stop = new AbortController()
  const chrome = fakeChrome(observer, { navigate: () => {
    chrome.emit('requestWillBeSent', { ...document, request: { url } })
    chrome.emit('requestWillBeSent', { ...document,
      request: { url: 'https://private-redirect.test/page', headers: { authorization: 'private-secret' } },
      redirectResponse: {
        status: 301, protocol: 'private-alpn', securityState: 'private-error',
        timing: { proxyStart: 1, proxyEnd: 5, sslStart: -1, sslEnd: -1 },
      },
    })
    chrome.emit('loadingFailed', { ...document, canceled: false, errorText: 'net::ERR_SOCKS_CONNECTION_FAILED' })
    chrome.emit('loadingFailed', { requestId: 'asset', errorText: 'private-error https://private-redirect.test/' })
    chrome.emit('loadingFailed', { requestId: 'asset2', errorText: 'net::ERR_PRIVATE_TOKEN' })
    stop.abort()
    stop.signal.throwIfAborted()
  } })
  const page = await openPage(chrome, url, stop.signal, 1, observer)
  assert.equal(page.error, 'Deadline reached')
  assert.equal(page.diagnostics.phase, 'navigate')
  assert.equal(page.diagnostics.navigation_reply_received, false)
  assert.deepEqual(page.diagnostics.network, { requests: 2, responses: 0, finished: 0, failed: 3 })
  const main = page.diagnostics.main_document
  assert.equal(main.correlation, 'request_url')
  assert.equal(main.redirects, 1)
  assert.ok(main.failed_ms >= main.request_ms)
  assert.equal(main.error, 'net::ERR_SOCKS_CONNECTION_FAILED')
  assert.equal(main.canceled, false)
  assert.deepEqual(main.last_redirect, { http_status: 301, protocol: 'other', proxy_ms: 4 })
  const errors = Object.fromEntries(observer.networkErrors)
  assert.deepEqual(errors, { 'net::ERR_SOCKS_CONNECTION_FAILED': 1, 'Other network error': 2 })
  assert.doesNotMatch(JSON.stringify({ page, errors }), /private|example\.test/i)
})

test('scopes Document observations to the session and correlates them by navigation loader', async () => {
  const observer = createSmokeObserver()
  const stop = new AbortController()
  const chrome = fakeChrome(observer, {
    navigate: () => {
      chrome.emit('responseReceived', { ...document, response }, 'unattached')
      chrome.emit('requestWillBeSent', { ...document, request: { url: 'https://private-canonical.test/' } })
      chrome.emit('requestWillBeSent', {
        ...document, requestId: 'subframe', loaderId: 'other-loader', frameId: 'subframe', request: { url },
      })
      chrome.emit('responseReceived', {
        ...document, requestId: 'subframe', loaderId: 'other-loader', frameId: 'subframe', response,
      })
      return navigation
    },
    evaluate: () => {
      setImmediate(() => stop.abort())
      return { result: { value: { ready: false, protocol: 'https:', chars: 0 } } }
    },
  })
  const page = await openPage(chrome, url, stop.signal, 1, observer)
  assert.equal(page.error, 'Deadline reached')
  assert.equal(page.diagnostics.navigation_reply_received, true)
  assert.equal(page.diagnostics.navigation_loader_present, true)
  assert.equal(page.diagnostics.navigation_loader_document_response, false)
  assert.equal(page.diagnostics.main_document.correlation, 'navigation_loader')
  assert.equal(page.diagnostics.main_document.response, undefined)
  assert.equal(page.diagnostics.dom.ready, false)
  assert.equal(page.diagnostics.dom.body_text_chars, 0)
})

test('retains failed validation and reports observed Document response and completion', async () => {
  const observer = createSmokeObserver()
  const chrome = fakeChrome(observer, { navigate: () => {
    chrome.emit('requestWillBeSent', { ...document, request: { url } })
    chrome.emit('responseReceived', { ...document, response: {
      ...response, status: 503, connectionReused: true,
      timing: { sendStart: 2, receiveHeadersEnd: 22, sslStart: 10, sslEnd: 3 },
    } })
    chrome.emit('loadingFinished', document)
    return navigation
  } })
  const page = await openPage(chrome, url, new AbortController().signal, 1, observer)
  assert.equal(page.verified, false)
  assert.equal(page.http_status, 503)
  assert.equal(page.diagnostics.phase, 'evaluated')
  assert.equal(page.diagnostics.dom.ready, true)
  const main = page.diagnostics.main_document
  assert.ok(main.finished_ms >= main.response_ms)
  assert.deepEqual(main.response, {
    http_status: 503, protocol: 'h2', security_state: 'secure', connection_reused: true,
    request_to_headers_ms: 20,
  })
  assert.equal(page.diagnostics.subresources, undefined)
})

test('distinguishes pending parser scripts and subframe bodies from completed or failed resources', async () => {
  const observer = createSmokeObserver()
  const stop = new AbortController()
  const crossOrigin = 'https://private-subframe.test/private-path?private-query'
  const script = { ...navigation, requestId: 'private-script', type: 'Script' }
  const subframe = { ...document, requestId: 'private-iframe', loaderId: 'child-loader', frameId: 'child-frame' }
  const chrome = fakeChrome(observer, {
    navigate: () => {
      chrome.emit('requestWillBeSent', { ...document, request: { url } })
      chrome.emit('responseReceived', { ...document, response: { ...response, url } })
      chrome.emit('loadingFinished', document)
      chrome.emit('requestWillBeSent', { ...script,
        initiator: { type: 'parser', url }, request: { url: 'https://example.test/private-filename.js?private-query' },
      })
      chrome.emit('requestWillBeSent', { ...subframe, request: { url: crossOrigin } })
      chrome.emit('responseReceived', { ...subframe, response: {
        ...response, url: crossOrigin, timing: { dnsStart: 2, dnsEnd: 13, connectStart: 14, connectEnd: 50 },
      } })
      const image = { ...navigation, requestId: 'private-image', type: 'Image' }
      chrome.emit('requestWillBeSent', { ...image, request: { url: 'https://example.test/private-icon.png' } })
      chrome.emit('loadingFinished', image)
      const other = { ...navigation, requestId: 'private-other', type: 'private-type' }
      chrome.emit('requestWillBeSent', { ...other, initiator: { type: 'private-type' }, request: { url } })
      chrome.emit('loadingFailed', { ...other, errorText: 'net::ERR_NAME_NOT_RESOLVED' })
      return navigation
    },
    evaluate: () => {
      setImmediate(() => stop.abort())
      return { result: { value: { ready: false, protocol: 'https:', chars: 156 } } }
    },
  })
  const page = await openPage(chrome, url, stop.signal, 1, observer)
  assert.equal(page.error, 'Deadline reached')
  assert.equal(page.diagnostics.dom.ready, false)
  assert.equal(page.diagnostics.main_document.response.http_status, 200)
  const { pending_count, pending, recent } = page.diagnostics.subresources
  assert.equal(pending_count, 2)
  assert.deepEqual(pending.map(({ request_ms, ...resource }) => resource), [
    { type: 'Script', stage: 'awaiting_headers', redirects: 0, initiator: 'parser',
      same_origin: true, same_origin_path_kind: 'script', frame: 'top' },
    { type: 'Document', stage: 'awaiting_completion', redirects: 0, response_ms: pending[1].response_ms,
      same_origin: false, frame: 'subframe',
      response: { http_status: 200, protocol: 'h2', security_state: 'secure', dns_ms: 11, connect_ms: 36 } },
  ])
  assert.ok(pending[1].response_ms >= pending[1].request_ms)
  assert.equal(recent[0].stage, 'finished')
  assert.ok(recent[0].finished_ms >= recent[0].request_ms)
  assert.equal(recent[1].stage, 'failed')
  assert.equal(recent[1].type, 'Other')
  assert.equal(recent[1].error, 'net::ERR_NAME_NOT_RESOLVED')
  assert.ok(recent[1].failed_ms >= recent[1].request_ms)
  assert.doesNotMatch(JSON.stringify(page), /private|example\.test/)
})

test('limits emitted pending resources while reporting the full count', async () => {
  const observer = createSmokeObserver()
  const stop = new AbortController()
  const chrome = fakeChrome(observer, { navigate: () => {
    for (let index = 0; index < 12; index++) {
      chrome.emit('requestWillBeSent', { requestId: String(index), type: 'Fetch', request: { url } })
    }
    stop.abort()
    stop.signal.throwIfAborted()
  } })
  const page = await openPage(chrome, url, stop.signal, 1, observer)
  assert.equal(page.diagnostics.subresources.pending_count, 12)
  assert.equal(page.diagnostics.subresources.pending.length, 8)
})

test('sanitizes navigation errors and browser command failures', async () => {
  const observer = createSmokeObserver()
  const signal = new AbortController().signal
  const navigationError = await openPage(fakeChrome(observer, {
    navigate: () => ({ errorText: 'net::ERR_PROXY_CONNECTION_FAILED' }),
  }), url, signal, 1, observer)
  assert.equal(navigationError.error, 'net::ERR_PROXY_CONNECTION_FAILED')
  assert.equal(navigationError.diagnostics.navigation_loader_present, false)
  assert.equal(navigationError.diagnostics.navigation_error, 'net::ERR_PROXY_CONNECTION_FAILED')

  const unknownError = await openPage(fakeChrome(observer, {
    navigate: () => ({ errorText: 'net::ERR_PRIVATE_TOKEN' }),
  }), url, signal, 1, observer)
  assert.equal(unknownError.error, 'Navigation failed')
  assert.equal(unknownError.diagnostics.navigation_error, 'Other network error')
  assert.doesNotMatch(JSON.stringify(unknownError), /PRIVATE_TOKEN/)

  const failedCommand = await openPage(fakeChrome(observer, {
    navigate: () => { throw new Error('https://private-redirect.test/') },
  }), url, signal, 1, observer)
  assert.equal(failedCommand.error, 'Browser command failed')
  assert.equal(failedCommand.diagnostics.phase, 'navigate')
  assert.doesNotMatch(JSON.stringify(failedCommand), /private/)
})
