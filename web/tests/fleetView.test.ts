import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import { resetMe } from '../src/composables/useMe'
import { useNavigation } from '../src/composables/useNavigation'
import { routes } from '../src/router'
import FleetView from '../src/views/FleetView.vue'

const sandbox = {
  id: '123456abcdef', name: 'worker', state: 'STATE_RUNNING', template: 'base',
  cpus: 2, memoryMib: '2048', createdAtUnix: '123', policy: 'balanced',
}
const local = { name: 'local', generation: null, error: null, sandboxes: [sandbox] }
const lab = {
  name: 'lab', generation: 'a'.repeat(32), error: null,
  sandboxes: [{ ...sandbox, state: 'STATE_STOPPED', policy: 'isolated' }],
}
const base = '/fleet/lab/' + lab.generation + '/'
const offline = { name: 'west', generation: 'b'.repeat(32), error: 'Host timed out.', sandboxes: [] }
const inventory = () => Response.json({ hosts: [local, lab, offline] })

enableAutoUnmount(afterEach)
afterEach(() => {
  resetMe()
  history.replaceState(null, '', '/')
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

async function page(fetch: typeof window.fetch, mode: 'local' | 'hosted' = 'local') {
  resetMe({ mode })
  vi.stubGlobal('fetch', fetch)
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push('/inventory')
  const wrapper = mount(FleetView, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

it('pins duplicate sandbox IDs to distinct hosts and combines search with the host filter', async () => {
  const fetch = vi.fn(async () => inventory())
  const w = await page(fetch)
  expect(fetch).toHaveBeenCalledWith('/api/v1/fleet/sandboxes', expect.objectContaining({ method: 'GET' }))
  expect(useNavigation().value.map(item => item.to)).not.toContain('/inventory')
  expect(w.get('a[aria-label="worker on local"]').attributes('href')).toBe('/sandboxes/' + sandbox.id)
  expect(w.get('a[aria-label="worker on lab"]').attributes('href')).toBe(base + 'sandboxes/' + sandbox.id)
  expect(w.get('[role=status]').text()).toContain('west')
  expect(w.text()).toContain('Host timed out.')
  expect(w.text()).toContain('2 / 3 hosts reporting')
  expect(w.text()).toContain('2 GiB')
  await w.get('input[type=search]').setValue(' ISOLATED ')
  expect(w.findAll('tbody tr')).toHaveLength(1)
  expect(w.get('tbody').text()).toContain('lab')
  await w.get('select').setValue('/')
  expect(w.text()).toContain('No matching sandboxes')
  await w.get('.tools button').trigger('click')
  expect(w.findAll('tbody tr')).toHaveLength(2)
  await w.get('select').setValue('/fleet/west/' + offline.generation + '/')
  expect(w.text()).toContain('Inventory unavailable')
  expect(fetch).toHaveBeenCalledOnce()
})

it('keeps old filters pinned if a host is replaced on refresh', async () => {
  const replacement = { ...lab, generation: 'c'.repeat(32) }
  const w = await page(vi.fn().mockResolvedValueOnce(inventory())
    .mockResolvedValueOnce(Response.json({ hosts: [local, replacement] })))
  await w.get('select').setValue(base)
  await w.get('.page-head button').trigger('click')
  await flushPromises()
  expect(w.text()).toContain('This host registration changed')
  expect(w.find('tbody a').exists()).toBe(false)
  await w.get('.tools button').trigger('click')
  expect(w.get('a[aria-label="worker on lab"]').attributes('href'))
    .toBe('/fleet/lab/' + replacement.generation + '/sandboxes/' + sandbox.id)
})

it('retains a labeled previous snapshot on refresh failure and clears it on recovery', async () => {
  const fetch = vi.fn().mockResolvedValueOnce(inventory())
    .mockResolvedValueOnce(Response.json({ message: 'Registry unavailable' }, { status: 503 }))
    .mockResolvedValueOnce(Response.json({ hosts: [{ ...local, sandboxes: [] }] }))
  const w = await page(fetch)
  await w.get('.page-head button').trigger('click')
  await flushPromises()
  expect(w.get('[role=alert]').text()).toContain('Showing the last successful inventory')
  expect(w.findAll('tbody tr')).toHaveLength(2)
  await w.get('.page-head button').trigger('click')
  await flushPromises()
  expect(w.find('[role=alert]').exists()).toBe(false)
  expect(w.text()).toContain('No sandboxes on reporting hosts')
})

it('polls visible tabs without overlapping requests and aborts in-flight work on unmount', async () => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
  const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true)
  const fetch = vi.fn().mockResolvedValueOnce(inventory()).mockReturnValue(new Promise(() => {}))
  const w = await page(fetch)
  vi.advanceTimersByTime(30_000)
  expect(fetch).toHaveBeenCalledOnce()
  hidden.mockReturnValue(false)
  vi.advanceTimersByTime(30_000)
  expect(fetch).toHaveBeenCalledTimes(2)
  vi.advanceTimersByTime(60_000)
  document.dispatchEvent(new Event('visibilitychange'))
  expect(fetch).toHaveBeenCalledTimes(2)
  const signal = fetch.mock.calls[1]![1].signal as AbortSignal
  expect(signal.aborted).toBe(false)
  w.unmount()
  expect(signal.aborted).toBe(true)
  vi.advanceTimersByTime(30_000)
  document.dispatchEvent(new Event('visibilitychange'))
  expect(fetch).toHaveBeenCalledTimes(2)
})

it('rejects invalid registrations and never treats an unpinned remote as local', async () => {
  const w = await page(vi.fn().mockResolvedValueOnce(Response.json({ hosts: [local, { ...lab, generation: null }] })))
  expect(w.get('[role=alert]').text()).toContain('Invalid fleet registration')
  expect(w.find('tbody a').exists()).toBe(false)
})

it('isolates malformed sandbox links to their host', async () => {
  const bad = { ...lab, sandboxes: [{ ...sandbox, id: '../../other' }] }
  const w = await page(vi.fn().mockResolvedValueOnce(Response.json({ hosts: [local, bad] })))
  expect(w.get('[role=status]').text()).toContain('Invalid sandbox list')
  expect(w.findAll('tbody a')).toHaveLength(1)
  expect(w.get('tbody a').attributes('href')).toBe('/sandboxes/' + sandbox.id)
})

it('waits for a confirmed local identity before loading inventory', async () => {
  resetMe()
  let identify!: (response: Response) => void
  const fetch = vi.fn().mockReturnValueOnce(new Promise<Response>(resolve => { identify = resolve }))
    .mockResolvedValueOnce(inventory())
  vi.stubGlobal('fetch', fetch)
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push('/inventory')
  const w = mount(FleetView, { global: { plugins: [router] } })
  await flushPromises()
  expect(w.text()).toContain('Checking controller')
  expect(fetch.mock.calls.map(call => call[0])).toEqual(['/api/v1/me'])
  identify(Response.json({ mode: 'local' }))
  await flushPromises()
  expect(fetch.mock.calls.map(call => call[0])).toEqual(['/api/v1/me', '/api/v1/fleet/sandboxes'])
  expect(w.findAll('tbody tr')).toHaveLength(2)
})

it('hides Fleet and makes no inventory request in hosted sessions', async () => {
  const fetch = vi.fn()
  const w = await page(fetch, 'hosted')
  expect(useNavigation().value.map(n => n.to)).not.toContain('/inventory')
  expect(w.text()).toContain('Page not found')
  expect(fetch).not.toHaveBeenCalled()
})

it('hides Fleet and makes no inventory request in remote documents', async () => {
  history.replaceState(null, '', base + 'inventory')
  vi.resetModules()
  const fetch = vi.fn()
  vi.stubGlobal('fetch', fetch)
  const me = await import('../src/composables/useMe')
  me.resetMe({ mode: 'local' })
  const { unavailable } = await import('../src/api/target')
  expect(unavailable('/inventory')).toBe(true)
  const { useNavigation: remoteNavigation } = await import('../src/composables/useNavigation')
  expect(remoteNavigation().value.map(n => n.to)).not.toContain('/inventory')
  const remoteView = (await import('../src/views/FleetView.vue')).default
  const router = createRouter({ history: createMemoryHistory(base), routes })
  const w = mount(remoteView, { global: { plugins: [router] } })
  await flushPromises()
  expect(w.text()).toContain('Page not found')
  expect(fetch).not.toHaveBeenCalled()
})
