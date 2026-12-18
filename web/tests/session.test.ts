import { beforeEach, describe, expect, it, vi } from 'vitest'
import { bootstrapSession, resetSessionState, sessionEnded } from '../src/api/session'

function fakeHistory() {
  return { state: { k: 1 }, replaceState: vi.fn() }
}

describe('bootstrapSession', () => {
  beforeEach(() => resetSessionState())

  it('POSTs the hash token to /api/v1/session and strips it from the URL', async () => {
    const hist = fakeHistory()
    const order: string[] = []
    hist.replaceState.mockImplementation(() => order.push('strip'))
    const doFetch = vi.fn<typeof fetch>(async () => {
      order.push('post')
      return new Response(null, { status: 204 })
    })
    await bootstrapSession({ hash: '#t=abc123', pathname: '/sandboxes/x', search: '?q=1' }, hist, doFetch)

    expect(hist.replaceState).toHaveBeenCalledWith({ k: 1 }, '', '/sandboxes/x?q=1')
    expect(doFetch).toHaveBeenCalledTimes(1)
    const [url, init] = doFetch.mock.calls[0]!
    expect(url).toBe('/api/v1/session')
    expect(init?.method).toBe('POST')
    expect(init?.credentials).toBe('same-origin')
    expect((init?.headers as Record<string, string>)['X-SBX-Request']).toBe('1')
    expect(JSON.parse(init?.body as string)).toEqual({ token: 'abc123' })
    // The token leaves the address bar before the network call is made.
    expect(order).toEqual(['strip', 'post'])
    expect(sessionEnded.value).toBe(false)
  })

  it('keeps other fragment parameters', async () => {
    const hist = fakeHistory()
    const doFetch = vi.fn<typeof fetch>(async () => new Response(null, { status: 204 }))
    await bootstrapSession({ hash: '#t=abc&x=1', pathname: '/', search: '' }, hist, doFetch)
    expect(hist.replaceState).toHaveBeenCalledWith({ k: 1 }, '', '/#x=1')
  })

  it('does nothing without a token', async () => {
    const hist = fakeHistory()
    const doFetch = vi.fn<typeof fetch>()
    await bootstrapSession({ hash: '', pathname: '/', search: '' }, hist, doFetch)
    await bootstrapSession({ hash: '#other=1', pathname: '/', search: '' }, hist, doFetch)
    expect(doFetch).not.toHaveBeenCalled()
    expect(hist.replaceState).not.toHaveBeenCalled()
  })

  it('strips the token even when it is refused, and ends the session', async () => {
    const hist = fakeHistory()
    const doFetch = vi.fn<typeof fetch>(async () => new Response('{"code":"UNAUTHENTICATED"}', { status: 401 }))
    await bootstrapSession({ hash: '#t=stale', pathname: '/', search: '' }, hist, doFetch)
    expect(hist.replaceState).toHaveBeenCalledWith({ k: 1 }, '', '/')
    expect(sessionEnded.value).toBe(true)
  })

  it('strips the token when the server cannot be reached', async () => {
    const hist = fakeHistory()
    const doFetch = vi.fn<typeof fetch>(async () => {
      throw new TypeError('Failed to fetch')
    })
    await bootstrapSession({ hash: '#t=abc', pathname: '/', search: '' }, hist, doFetch)
    expect(hist.replaceState).toHaveBeenCalledWith({ k: 1 }, '', '/')
  })
})
