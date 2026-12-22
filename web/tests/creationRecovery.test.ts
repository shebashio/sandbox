import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import type { Me } from '../src/api/types'

const generation = 'a1'.repeat(16)
const job = {
  id: 'a'.repeat(32), startedAtMs: Date.now(), stage: 'Create', template: 'base',
  downloadedBytes: 16_500_000, totalBytes: 50_000_000, cloneQueued: false,
}
const sandbox = { id: 'abcdef123456', name: 'dev', state: 'STATE_RUNNING', reused: false }
const done = { ...job, stage: 'Done', sandbox }
const local = '/api/v1/creations'
const remote = '/api/v1/hosts/lab/' + generation + '/creations'

enableAutoUnmount(afterEach)
afterEach(() => {
  history.replaceState(null, '', '/')
  localStorage.removeItem('sbx.creation.seen')
  vi.useRealTimers()
  vi.unstubAllGlobals()
  vi.resetModules()
})

async function boot(fetch: typeof window.fetch, me: Me | null, fleet = false) {
  if (fleet) history.replaceState(null, '', '/fleet/lab/' + generation + '/')
  const { resetMe } = await import('../src/composables/useMe')
  resetMe(me)
  const { default: App } = await import('../src/App.vue')
  const router = createRouter({
    history: createMemoryHistory(fleet ? '/fleet/lab/' + generation + '/' : '/'),
    routes: [
      { path: '/', component: { template: '<main />' } },
      { path: '/sandboxes/:name', name: 'sandbox', component: { template: '<main />' } },
    ],
  })
  await router.push('/')
  // Shell discovery is independent of the ordered /me and creation responses.
  vi.stubGlobal('fetch', (url: RequestInfo | URL, init?: RequestInit) =>
    url === '/api/v1/kubernetes' ? Promise.resolve(Response.json({ clusters: [] })) : fetch(url, init))
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const w = mount(App, {
    global: {
      plugins: [router],
      stubs: { AppSidebar: true, TopBar: true, CommandPalette: true, ConfirmDialog: true, Toasts: true },
    },
  })
  await flushPromises()
  return { w, router, resetMe }
}

async function tick() {
  await vi.advanceTimersByTimeAsync(1000)
  await flushPromises()
}

it.each(['local', 'remote', 'hosted'])('restores %s work with compact measured progress and no stale redirect', async mode => {
  const base = mode === 'remote' ? remote : local
  const fetch = vi.fn<typeof window.fetch>()
    .mockResolvedValueOnce(Response.json({ job })).mockResolvedValueOnce(Response.json(done))
  const { w, router } = await boot(fetch, mode === 'hosted' ? { mode, tenant: 'a' } : { mode: 'local' }, mode === 'remote')
  expect(w.get('[role=progressbar]').attributes('aria-valuenow')).toBe('33')
  expect(w.text()).toContain('16.5 MB / 50.0 MB')
  expect(w.text()).toContain('You can close this tab')
  await tick()
  expect(fetch.mock.calls.map(([url, init]) => [url, init?.method])).toEqual([[base, 'GET'], [base + '/' + job.id, 'GET']])
  expect(router.currentRoute.value.path).toBe('/')
  const prefix = mode === 'remote' ? '/fleet/lab/' + generation : ''
  expect(w.get('.creation a').attributes('href')).toBe(prefix + '/sandboxes/' + sandbox.id)
  await w.get('.creation button').trigger('click')
  expect(w.find('.creation').exists()).toBe(false)
})

it('retries the initial read and displays a completion once across fresh app instances', async () => {
  const fetch = vi.fn<typeof window.fetch>().mockRejectedValueOnce(Error('offline'))
    .mockResolvedValueOnce(Response.json({ job: done })).mockResolvedValueOnce(Response.json({ job: done }))
  const { w } = await boot(fetch, { mode: 'local' })
  await tick()
  expect(w.get('.creation a').text()).toBe('Open dev')
  expect(localStorage.getItem('sbx.creation.seen')).toBe(job.id)
  w.unmount()
  vi.resetModules()
  const { w: reopened } = await boot(fetch, { mode: 'local' })
  expect(fetch).toHaveBeenCalledTimes(3)
  expect(reopened.find('.creation').exists()).toBe(false)
})

it('restores a failed startup with a direct link and no automatic navigation', async () => {
  const fetch = vi.fn<typeof window.fetch>().mockResolvedValueOnce(Response.json({
    job: { ...done, stage: 'Failed', error: 'Startup failed.' },
  }))
  const { w, router } = await boot(fetch, { mode: 'local' })
  expect(w.get('[role=alert]').text()).toBe('Startup failed.')
  expect(w.get('.creation a').text()).toBe('Open dev')
  expect(router.currentRoute.value.path).toBe('/')
})

it('waits for authenticated tenant access, then drops stale reads on a scope change', async () => {
  let signIn!: (reply: Response) => void
  let old!: (reply: Response) => void
  const fetch = vi.fn<typeof window.fetch>()
    .mockReturnValueOnce(new Promise(resolve => { signIn = resolve }))
    .mockReturnValueOnce(new Promise(resolve => { old = resolve }))
    .mockResolvedValueOnce(Response.json({ job: null }))
  const { w, resetMe } = await boot(fetch, null)
  expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/api/v1/me'])
  signIn(Response.json({ mode: 'hosted', admin: true }))
  await flushPromises()
  resetMe({ mode: 'hosted', tenant: 'a', suspended: true })
  await flushPromises()
  expect(fetch).toHaveBeenCalledTimes(1)
  resetMe({ mode: 'hosted', tenant: 'a' })
  await flushPromises()
  expect(fetch).toHaveBeenCalledTimes(2)
  resetMe({ mode: 'hosted', tenant: 'b' })
  await flushPromises()
  old(Response.json({ job: done }))
  await flushPromises()
  expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/api/v1/me', local, local])
  expect(w.find('.creation').exists()).toBe(false)
})

it('does not overwrite a new submission if the initial status lookup returns late', async () => {
  let old!: (reply: Response) => void
  const fetch = vi.fn<typeof window.fetch>()
    .mockReturnValueOnce(new Promise(resolve => { old = resolve }))
    .mockResolvedValueOnce(Response.json(job, { status: 202 }))
    .mockResolvedValueOnce(Response.json(done))
  const { w } = await boot(fetch, { mode: 'local' })
  const { creation, submitCreation } = await import('../src/composables/useSandboxCreation')
  const submitted = submitCreation({ template: 'base', workspace: '/work' })
  old(Response.json({ job: { ...done, id: 'f'.repeat(32) } }))
  await flushPromises()
  expect(creation.value?.job?.id).toBe(job.id)
  expect(w.find('.creation').exists()).toBe(false)
  await tick()
  expect(await submitted).toMatchObject({ sandbox })
})

it('keeps creation query strings scoped to the exact generation without matching unrelated paths', async () => {
  history.replaceState(null, '', '/fleet/lab/' + generation + '/')
  const { scoped } = await import('../src/api/target')
  const query = '?repository=https%3A%2F%2Fexample.org%2Fdemo'
  expect(scoped(local + query)).toBe(remote + query)
  expect(scoped(local + 'Extra')).toBe(local + 'Extra')
})

it('recovers if a response stream drops after the headers arrive', async () => {
  const interrupted = new Response(new ReadableStream({ start(controller) { controller.error(Error('offline')) } }))
  const fetch = vi.fn<typeof window.fetch>().mockResolvedValueOnce(Response.json({ job }))
    .mockResolvedValueOnce(interrupted).mockResolvedValueOnce(Response.json(done))
  const { w } = await boot(fetch, { mode: 'local' })
  await tick()
  expect(w.text()).toContain('Reconnecting')
  expect(w.text()).toContain('33%')
  await tick()
  expect(w.get('.creation a').text()).toBe('Open dev')
  expect(fetch.mock.calls.every(([, init]) => init?.method === 'GET' && init.cache === 'no-store')).toBe(true)
})
