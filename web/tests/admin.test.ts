import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { getUsage, listTenants, resumeTenant, setQuota, suspendTenant } from '../src/api/admin'
import { ApiError, errorMessage } from '../src/api/client'
import { resetSessionState, sessionEnded } from '../src/api/session'

function reply(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const TENANT = {
  id: 't3',
  email: 'pat@example.com',
  state: 'active',
  quota: { maxSandboxes: 5, maxRunning: 2, maxCpus: 8, maxMemoryMib: '16384' },
}

describe('admin API client', () => {
  const fetchMock = vi.fn<typeof fetch>()
  beforeEach(() => {
    resetSessionState()
    fetchMock.mockReset()
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => vi.unstubAllGlobals())

  const call = (i = 0) => {
    const [url, init] = fetchMock.mock.calls[i]!
    return { url, init, headers: (init?.headers ?? {}) as Record<string, string> }
  }

  it('lists tenants with a plain GET (no body, no CSRF header needed)', async () => {
    fetchMock.mockResolvedValue(reply(200, { tenants: [TENANT] }))
    const r = await listTenants()
    expect(r.tenants?.[0]?.id).toBe('t3')
    const { url, init, headers } = call()
    expect(url).toBe('/api/v1/admin/tenants')
    expect(init?.method).toBe('GET')
    expect(init?.credentials).toBe('same-origin')
    expect(init?.body).toBeUndefined()
    expect(headers.Accept).toBe('application/json')
  })

  it('PUTs the whole quota with maxMemoryMib as a string', async () => {
    fetchMock.mockResolvedValue(reply(200, TENANT))
    const t = await setQuota('t3', { maxSandboxes: 5, maxRunning: 2, maxCpus: 0, maxMemoryMib: '16384' })
    expect(t.email).toBe('pat@example.com')
    const { url, init, headers } = call()
    expect(url).toBe('/api/v1/admin/tenants/t3/quota')
    expect(init?.method).toBe('PUT')
    expect(headers['X-SBX-Request']).toBe('1')
    expect(headers['Content-Type']).toBe('application/json')
    expect(init?.body).toBe('{"maxSandboxes":5,"maxRunning":2,"maxCpus":0,"maxMemoryMib":"16384"}')
  })

  it('sends only the four quota fields (the server refuses unknown ones)', async () => {
    fetchMock.mockResolvedValue(reply(200, TENANT))
    const extra = { maxSandboxes: 1, maxRunning: 1, maxCpus: 1, maxMemoryMib: '1', id: 't3' }
    await setQuota('t3', extra)
    expect(Object.keys(JSON.parse(call().init?.body as string) as object)).toEqual([
      'maxSandboxes',
      'maxRunning',
      'maxCpus',
      'maxMemoryMib',
    ])
  })

  it('suspends and resumes with a CSRF-guarded POST', async () => {
    fetchMock.mockImplementation(async () => reply(200, TENANT))
    await suspendTenant('t3')
    await resumeTenant('t3')
    for (const [i, action] of [
      [0, 'suspend'],
      [1, 'resume'],
    ] as const) {
      const { url, init, headers } = call(i)
      expect(url).toBe(`/api/v1/admin/tenants/t3/${action}`)
      expect(init?.method).toBe('POST')
      expect(headers['X-SBX-Request']).toBe('1')
      expect(init?.body).toBe('{}')
    }
  })

  it('escapes the tenant id in the path', async () => {
    fetchMock.mockResolvedValue(reply(200, TENANT))
    await suspendTenant('a/b?c')
    expect(call().url).toBe('/api/v1/admin/tenants/a%2Fb%3Fc/suspend')
  })

  it('asks for usage over N days', async () => {
    fetchMock.mockResolvedValue(reply(200, { from: '1', to: '2', usage: [] }))
    await getUsage(90)
    expect(call().url).toBe('/api/v1/admin/usage?days=90')
    expect(call().init?.method).toBe('GET')
  })

  it('refuses a day count the server would not take, without calling it', async () => {
    for (const bad of [0, 367, 1.5, Number.NaN]) {
      await expect(getUsage(bad)).rejects.toBeInstanceOf(RangeError)
    }
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('reports a refused admin call with the server code and message', async () => {
    fetchMock.mockResolvedValue(reply(403, { code: 'PERMISSION_DENIED', message: 'admins only' }))
    const err = (await listTenants().catch((e: unknown) => e)) as ApiError
    expect(err).toBeInstanceOf(ApiError)
    expect(err).toMatchObject({ code: 'PERMISSION_DENIED', status: 403, message: 'admins only' })
    expect(sessionEnded.value).toBe(false)
  })

  it.each([
    ['QUOTA', '2 running sandboxes is this tenant\'s limit'],
    ['RATE_LIMITED', 'too many changes; try again in a few seconds'],
  ])('surfaces 429 %s with the server message (what the toast shows)', async (code, message) => {
    fetchMock.mockResolvedValue(reply(429, { code, message }))
    const err = (await suspendTenant('t3').catch((e: unknown) => e)) as ApiError
    expect(err.code).toBe(code)
    expect(err.status).toBe(429)
    expect(errorMessage(err)).toBe(message)
  })
})
