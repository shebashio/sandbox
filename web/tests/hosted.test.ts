import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import { resetSessionState } from '../src/api/session'
import App from '../src/App.vue'
import { resetMe, whenTenantReady } from '../src/composables/useMe'
import { routes } from '../src/router'

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

async function mountApp(path: string) {
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(path)
  await router.isReady()
  const w = mount(App, { global: { plugins: [router] }, attachTo: document.body })
  await flushPromises()
  return w
}

describe('hosted identity states', () => {
  const fetchMock = vi.fn<typeof fetch>()
  beforeEach(() => {
    resetSessionState()
    fetchMock.mockReset()
    fetchMock.mockImplementation(async (input) =>
      String(input).startsWith('/api/v1/admin/') ? json({}) : json({ code: 'NOT_PROVISIONED', message: 'no tenant' }, 403),
    )
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => {
    vi.unstubAllGlobals()
    resetMe()
  })

  it('waits for /me before tenant calls, and makes none for an admin without a tenant', async () => {
    const ran: string[] = []
    resetMe({ mode: 'hosted', email: 'ops@example.com', admin: true })
    whenTenantReady(() => ran.push('no-tenant'))
    resetMe({ mode: 'local' })
    whenTenantReady(() => ran.push('local'))
    resetMe({ mode: 'hosted', email: 'pat@example.com', tenant: 't3' })
    whenTenantReady(() => ran.push('tenant'))
    await flushPromises()
    // The first waits until a tenant shows up (here: the later resetMe calls).
    expect(ran).toEqual(['local', 'tenant', 'no-tenant'])
  })

  it('shows an admin without a tenant a note on tenant pages, the admin page, and no failing calls', async () => {
    resetMe({ mode: 'hosted', email: 'ops@example.com', admin: true })
    const w = await mountApp('/')
    expect(w.text()).toContain('This account has no tenant')
    expect(w.find('a[href="/admin"]').exists()).toBe(true)
    expect(fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/v1/rpc/'))).toHaveLength(0)
    w.unmount()

    const a = await mountApp('/admin')
    expect(a.text()).not.toContain('This account has no tenant')
    expect(a.find('#admin-title').text()).toBe('Admin')
    expect(fetchMock.mock.calls.some(([u]) => u === '/api/v1/admin/tenants')).toBe(true)
    expect(fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/v1/rpc/'))).toHaveLength(0)
    a.unmount()
  })

  it('keeps a banner up while the tenant is suspended, and the app usable', async () => {
    resetMe({ mode: 'hosted', email: 'pat@example.com', tenant: 't3', suspended: true })
    const w = await mountApp('/system')
    const banner = w.find('.suspended[role=alert]')
    expect(banner.exists()).toBe(true)
    expect(banner.text()).toContain('This account is suspended')
    expect(banner.text()).toContain('refused')
    expect(w.find('#sys-title').exists()).toBe(true)
    w.unmount()
  })

  it('shows no banner for an active tenant', async () => {
    resetMe({ mode: 'hosted', email: 'pat@example.com', tenant: 't3' })
    const w = await mountApp('/system')
    expect(w.find('.suspended').exists()).toBe(false)
    w.unmount()
  })
})
