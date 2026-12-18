import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, rpc } from '../src/api/client'
import { resetSessionState, sessionEnded } from '../src/api/session'

function reply(status: number, body: unknown, statusText = ''): Response {
  return new Response(body === undefined ? null : typeof body === 'string' ? body : JSON.stringify(body), {
    status,
    statusText,
    headers: { 'Content-Type': 'application/json' },
  })
}

describe('rpc', () => {
  const fetchMock = vi.fn<typeof fetch>()
  beforeEach(() => {
    resetSessionState()
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('POSTs proto3 JSON with the CSRF header, JSON content type and same-origin credentials', async () => {
    fetchMock.mockResolvedValue(reply(200, { name: 'web-claude', state: 'STATE_RUNNING' }))
    const s = await rpc<{ name: string }>('Sandboxes', 'Get', { sandbox: 'web-claude' })
    expect(s.name).toBe('web-claude')
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [url, init] = fetchMock.mock.calls[0]!
    expect(url).toBe('/api/v1/rpc/Sandboxes/Get')
    expect(init?.method).toBe('POST')
    expect(init?.credentials).toBe('same-origin')
    const headers = init?.headers as Record<string, string>
    expect(headers['X-SBX-Request']).toBe('1')
    expect(headers['Content-Type']).toBe('application/json')
    expect(JSON.parse(init?.body as string)).toEqual({ sandbox: 'web-claude' })
  })

  it('adds query parameters when asked (hosted Create repository)', async () => {
    fetchMock.mockResolvedValue(reply(200, {}))
    await rpc('Sandboxes', 'Create', { template: 'claude' }, { query: { repository: 'https://example.com/r.git' } })
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/v1/rpc/Sandboxes/Create?repository=https%3A%2F%2Fexample.com%2Fr.git')
  })

  it('maps an error body to a typed ApiError', async () => {
    fetchMock.mockResolvedValue(reply(404, { code: 'NOT_FOUND', message: 'no sandbox named foo' }))
    const err = await rpc('Sandboxes', 'Get', { sandbox: 'foo' }).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ code: 'NOT_FOUND', message: 'no sandbox named foo', status: 404 })
    expect(sessionEnded.value).toBe(false)
  })

  it('falls back to the HTTP status when the body is not JSON', async () => {
    fetchMock.mockResolvedValue(new Response('<html>bad gateway</html>', { status: 412, statusText: 'Precondition Failed' }))
    const err = (await rpc('Sandboxes', 'CreateCheckpoint', { sandbox: 'x' }).catch((e: unknown) => e)) as ApiError
    expect(err.code).toBe('FAILED_PRECONDITION')
    expect(err.status).toBe(412)
    expect(err.message).toBe('Precondition Failed')
  })

  it('ends the session on 401', async () => {
    fetchMock.mockResolvedValue(reply(401, { code: 'UNAUTHENTICATED', message: 'session expired' }))
    const err = (await rpc('Sandboxes', 'List').catch((e: unknown) => e)) as ApiError
    expect(err.status).toBe(401)
    expect(err.code).toBe('UNAUTHENTICATED')
    expect(sessionEnded.value).toBe(true)
  })

  it('reports an unreachable server as UNAVAILABLE', async () => {
    fetchMock.mockRejectedValue(new TypeError('Failed to fetch'))
    const err = (await rpc('System', 'Info').catch((e: unknown) => e)) as ApiError
    expect(err.code).toBe('UNAVAILABLE')
    expect(err.status).toBe(0)
  })

  it('treats an empty 200 body as an empty message', async () => {
    fetchMock.mockResolvedValue(new Response(null, { status: 200 }))
    await expect(rpc('Sandboxes', 'Remove', { sandbox: 'x' })).resolves.toEqual({})
  })
})
