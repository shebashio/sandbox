import { ref } from 'vue'
import { mount, flushPromises } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import { applySnapshot, resetStats } from '../src/composables/useStats'
import { listCommand } from '../src/lib/fleet'
import SandboxesView from '../src/views/SandboxesView.vue'

vi.mock('../src/composables/useMe', () => ({
  whenTenantReady: vi.fn(),
  useMe: () => ({ me: ref(null), standalone: ref(false) }),
}))

async function fleet() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', component: {} }, { path: '/sandboxes/:name/:tab?', name: 'sandbox', component: {} }],
  })
  applySnapshot({ sandboxes: [
    { id: '1', name: 'alpha', template: 'base', policy: 'balanced', state: 'STATE_STOPPED', cpus: 2, memoryMib: '2048', createdAtUnix: '100' },
    { id: '2', name: 'beta', state: 'STATE_RUNNING', ports: [{ sandboxPort: 8080 }], createdAtUnix: '200' },
  ] })
  return mount(SandboxesView, { global: { plugins: [router], stubs: { NewSandboxDialog: true } } })
}

afterEach(() => {
  resetStats()
  sessionStorage.clear()
})

it('combines state and port filters and resets both from the empty result', async () => {
  const w = await fleet()
  await w.get('input[type=search]').setValue('8080')
  expect(w.findAll('article')).toHaveLength(1)
  expect(w.get('article h2').text()).toBe('beta')
  await w.get('select[aria-label="Filter by state"]').setValue('STATE_STOPPED')
  expect(w.text()).toContain('No matching sandboxes')
  await w.get('.empty button').trigger('click')
  expect(w.findAll('article')).toHaveLength(2)
  w.unmount()
})

it('orders the same rows in both layouts and links only running guests to a terminal', async () => {
  const w = await fleet()
  expect(w.get('article h2').text()).toBe('alpha')
  expect(w.findAll('a[href$="/terminal"]')).toHaveLength(1)
  expect(w.get('a[href$="/terminal"]').attributes('href')).toBe('/sandboxes/beta/terminal')
  await w.get('select[aria-label="Sort by"]').setValue('new')
  expect(w.get('article h2').text()).toBe('beta')
  await w.get('[aria-label="list view"]').trigger('click')
  expect(w.get('tbody tr').text()).toContain('beta')
  w.unmount()
})

it('updates configured totals when the fleet stops', async () => {
  const w = await fleet()
  expect(w.text()).toContain('Average CPU')
  applySnapshot({ sandboxes: [{ id: '1', name: 'alpha', template: 'base', policy: 'balanced', state: 'STATE_STOPPED', cpus: 2, memoryMib: '2048' }] })
  await w.vm.$nextTick()
  expect(w.get('dl').text()).toContain('2 GiB')
  expect(w.get('dl').text()).toContain('Configured CPUs')
  expect(w.find('a[href$="/terminal"]').exists()).toBe(false)
  w.unmount()
})

it('keeps the live selection, CLI and API request consistent', async () => {
  const w = await fleet()
  await w.get('[aria-label="Filter by template"]').setValue('base')
  await w.get('[aria-label="Filter by policy"]').setValue('balanced')
  await w.get('[aria-label="Filter by state"]').setValue('STATE_STOPPED')
  await w.get('input[type=search]').setValue(' ALP ')
  expect(w.findAll('article')).toHaveLength(1)
  await w.get('.page-head button').trigger('click')
  await flushPromises()
  const [command, body] = w.findAll('pre')
  expect(command?.text()).toBe('sbx ls --state=stopped --template=base --policy=balanced --search=ALP')
  expect(JSON.parse(body!.text())).toEqual({ template: 'base', policy: 'balanced', search: 'ALP', state: 'STATE_STOPPED' })
  w.unmount()
})

it('quotes searches as a single shell argument', () => {
  expect(listCommand({ search: "a'b $(echo x)" })).toBe("sbx ls --search='a'\\''b $(echo x)'")
  expect(listCommand({ search: '--quiet' })).toBe('sbx ls --search=--quiet')
})

it('exports a fresh filtered API result as an array even for an empty response', async () => {
  const w = await fleet()
  const request = vi.fn().mockResolvedValue(new Response('{}', { headers: { 'Content-Type': 'application/json' } }))
  const create = vi.fn(() => 'blob:local')
  const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})
  vi.stubGlobal('fetch', request)
  vi.stubGlobal('URL', class extends URL {
    static override createObjectURL = create
    static override revokeObjectURL = vi.fn()
  })
  try {
    await w.get('[aria-label="Filter by policy"]').setValue('balanced')
    await w.get('.page-head button').trigger('click')
    await flushPromises()
    await w.get('dialog .btn-primary').trigger('click')
    await flushPromises()
    expect(request).toHaveBeenCalledWith('/api/v1/rpc/Sandboxes/List', expect.objectContaining({
      method: 'POST', body: '{"policy":"balanced"}',
    }))
    expect(click).toHaveBeenCalledOnce()
    expect(w.get('dialog [role="status"]').text()).toBe('Exported 0 sandboxes')
    expect(create).toHaveBeenCalledWith(expect.objectContaining({ type: 'application/json', size: 2 }))
  } finally {
    w.unmount()
    vi.unstubAllGlobals()
  }
})
