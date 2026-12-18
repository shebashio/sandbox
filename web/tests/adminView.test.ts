import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetSessionState } from '../src/api/session'
import { useConfirmState } from '../src/composables/useConfirm'
import { resetMe } from '../src/composables/useMe'
import { useToasts } from '../src/composables/useToasts'
import AdminView from '../src/views/AdminView.vue'

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const ACTIVE = {
  id: 't3',
  email: 'pat@example.com',
  state: 'active',
  createdUnix: '1765900000',
  quota: { maxSandboxes: 5, maxRunning: 2, maxCpus: 8, maxMemoryMib: '16384' },
  now: { sandboxes: 3, running: 1, cpus: 2, memoryMib: '2048', seenUnix: '1765990000' },
  usage30d: { runningSeconds: '86400', cpuSeconds: '172800', mibSeconds: '176947200' },
}
const SUSPENDED = { id: 't4', email: 'sam@example.com', state: 'suspended' }

describe('AdminView', () => {
  const fetchMock = vi.fn<typeof fetch>()
  const calls: { url: string; method: string; body: string | undefined }[] = []
  let tenants: unknown[] = []

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    resetSessionState()
    resetMe({ mode: 'hosted', email: 'ops@example.com', admin: true })
    calls.length = 0
    tenants = [ACTIVE, SUSPENDED]
    useToasts().toasts.value = []
    fetchMock.mockReset()
    fetchMock.mockImplementation(async (input, init) => {
      const url = String(input)
      const method = init?.method ?? 'GET'
      calls.push({ url, method, body: init?.body as string | undefined })
      if (url === '/api/v1/admin/tenants') return json({ tenants })
      if (url.startsWith('/api/v1/admin/usage')) {
        return json({ from: '1763400000', to: '1765990000', usage: [{ tenant: 't3', email: 'pat@example.com', ...ACTIVE.usage30d }] })
      }
      // A stateful server: what a change returns, the next list shows.
      const save = (t: object) => {
        tenants = [t, ...tenants.slice(1)]
        return json(t)
      }
      if (url.endsWith('/t3/quota')) return save({ ...ACTIVE, quota: JSON.parse(String(init?.body)) as object })
      if (url.endsWith('/t3/suspend')) return save({ ...ACTIVE, state: 'suspended' })
      if (url.endsWith('/t4/resume')) {
        tenants = [tenants[0], { ...SUSPENDED, state: 'active' }]
        return json(tenants[1])
      }
      return json({ code: 'NOT_FOUND', message: 'no such call' }, 404)
    })
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => {
    vi.useRealTimers()
    vi.unstubAllGlobals()
    resetMe()
  })

  const tenantCalls = () => calls.filter((c) => c.url === '/api/v1/admin/tenants').length

  it('lists tenants: state, now, quota, usage and actions', async () => {
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    const rows = w.findAll('table[aria-busy] tbody tr')
    const first = rows[0]!.text()
    expect(first).toContain('t3')
    expect(first).toContain('pat@example.com')
    expect(first).toContain('active')
    expect(first).toContain('3 sandboxes · 1 running')
    expect(first).toContain('2 vCPUs · 2 GiB')
    expect(first).toContain('sandboxes 5 · running 2')
    expect(first).toContain('vCPUs 8 · memory 16 GiB')
    expect(first).toContain('24 h running')
    expect(first).toContain('48 vCPU-h · 48 GiB-h')
    expect(first).toContain('Suspend')
    const second = rows[1]!
    expect(second.find('.pill-danger').text()).toBe('suspended')
    expect(second.text()).toContain('—') // no meter reading yet
    expect(second.text()).toContain('no limit')
    expect(second.text()).toContain('Resume')
    expect(w.text()).toContain('sbx-api tenant')
    w.unmount()
  })

  it('refreshes the list every 15 s while open, and stops when closed', async () => {
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    expect(tenantCalls()).toBe(1)
    vi.advanceTimersByTime(15_000)
    await flushPromises()
    expect(tenantCalls()).toBe(2)
    w.unmount()
    vi.advanceTimersByTime(60_000)
    await flushPromises()
    expect(tenantCalls()).toBe(2)
  })

  it('edits a quota: validates, then PUTs memory as a string and shows the reply', async () => {
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    await w.find('button[aria-label="Edit the quota of t3"]').trigger('click')
    await flushPromises()
    const mem = w.find<HTMLInputElement>('input#quota-maxMemoryMib')
    expect(mem.element.value).toBe('16384')

    await w.find('input#quota-maxRunning').setValue('-1')
    await w.find('form#quota-form').trigger('submit')
    await flushPromises()
    expect(w.find('.field .error').text()).toMatch(/whole number/)
    expect(calls.some((c) => c.method === 'PUT')).toBe(false)

    await w.find('input#quota-maxRunning').setValue('4')
    await mem.setValue('32768')
    await w.find('form#quota-form').trigger('submit')
    await flushPromises()
    const put = calls.find((c) => c.method === 'PUT')
    expect(put?.url).toBe('/api/v1/admin/tenants/t3/quota')
    expect(JSON.parse(put!.body!)).toEqual({ maxSandboxes: 5, maxRunning: 4, maxCpus: 8, maxMemoryMib: '32768' })
    expect(w.find('form#quota-form').exists()).toBe(false)
    expect(w.findAll('tbody tr')[0]!.text()).toContain('running 4')
    expect(w.findAll('tbody tr')[0]!.text()).toContain('memory 32 GiB')
    w.unmount()
  })

  it('updates the row from the PUT reply even when the list cannot be fetched again', async () => {
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    fetchMock.mockImplementation(async (input, init) => {
      const url = String(input)
      if (url.endsWith('/t3/quota')) return json({ ...ACTIVE, quota: JSON.parse(String(init?.body)) as object })
      return json({ code: 'UNAVAILABLE', message: 'tenant router down' }, 503)
    })
    await w.find('button[aria-label="Edit the quota of t3"]').trigger('click')
    await flushPromises()
    await w.find('input#quota-maxCpus').setValue('0')
    await w.find('form#quota-form').trigger('submit')
    await flushPromises()
    expect(w.findAll('tbody tr')[0]!.text()).toContain('vCPUs no limit')
    expect(w.text()).toContain('tenant router down')
    w.unmount()
  })

  it('suspends only after the confirm dialog says yes, then resumes without asking', async () => {
    const { pending, answer } = useConfirmState()
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()

    await w.find('button[aria-label="Suspend t3"]').trigger('click')
    expect(pending.value?.message).toMatch(/refused/)
    expect(pending.value?.message).toMatch(/stopped and saved/)
    expect(pending.value?.detail).toContain('1 running sandbox will stop')
    answer(false)
    await flushPromises()
    expect(calls.some((c) => c.url.endsWith('/suspend'))).toBe(false)

    await w.find('button[aria-label="Suspend t3"]').trigger('click')
    answer(true)
    await flushPromises()
    const post = calls.find((c) => c.url.endsWith('/t3/suspend'))
    expect(post?.method).toBe('POST')

    await w.find('button[aria-label="Resume t4"]').trigger('click')
    await flushPromises()
    expect(calls.some((c) => c.url === '/api/v1/admin/tenants/t4/resume' && c.method === 'POST')).toBe(true)
    // The list is fetched again after each action.
    expect(tenantCalls()).toBe(3)
    w.unmount()
  })

  it('shows usage for the chosen number of days', async () => {
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    expect(calls.some((c) => c.url === '/api/v1/admin/usage?days=30')).toBe(true)
    const usage = w.findAll('table')[1]!
    expect(usage.find('caption').text()).toBe('Usage per tenant')
    expect(usage.text()).toContain('t3')
    expect(usage.text()).toContain('48')
    const seven = w.findAll('button[role=radio]').find((b) => b.text() === '7 days')
    await seven!.trigger('click')
    await flushPromises()
    expect(calls.some((c) => c.url === '/api/v1/admin/usage?days=7')).toBe(true)
    w.unmount()
  })

  it('shows the server message when an action is over quota or rate-limited', async () => {
    fetchMock.mockImplementation(async (input) => {
      const url = String(input)
      if (url === '/api/v1/admin/tenants') return json({ tenants })
      if (url.startsWith('/api/v1/admin/usage')) return json({})
      return json({ code: 'RATE_LIMITED', message: 'slow down: 10 changes a minute' }, 429)
    })
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    await w.find('button[aria-label="Resume t4"]').trigger('click')
    await flushPromises()
    expect(useToasts().toasts.value.map((t) => [t.kind, t.text])).toContainEqual(['error', 'slow down: 10 changes a minute'])
    w.unmount()
  })

  it('tells anybody but an admin that the page is not for them, and calls nothing', async () => {
    resetMe({ mode: 'hosted', email: 'pat@example.com', tenant: 't3' })
    const w = mount(AdminView, { attachTo: document.body })
    await flushPromises()
    expect(w.text()).toContain('Administrators only')
    expect(calls).toHaveLength(0)
    w.unmount()
  })
})
