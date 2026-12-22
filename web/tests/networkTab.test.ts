import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { useConfirmState } from '../src/composables/useConfirm'
import { applySnapshot, resetStats } from '../src/composables/useStats'
import SandboxDetailView from '../src/views/SandboxDetailView.vue'
import NetworkView from '../src/views/NetworkView.vue'

vi.mock('../src/views/sandbox/TerminalTab.vue', () => ({ default: {} }))
vi.mock('vue-router', () => ({ useRouter: () => ({}), RouterLink: { template: '<a><slot /></a>' } }))
vi.mock('../src/composables/useMe', () => ({ whenTenantReady: vi.fn() }))
vi.mock('../src/composables/usePolicies', () => ({
  usePolicies: () => ({ named: () => ({ name: 'shared', builtin: false }), refresh: vi.fn() }),
}))

const alpha = { id: '111111111111', name: 'alpha', policy: 'shared' }
const beta = { id: '222222222222', name: 'beta', policy: 'shared' }
const blocked = { sandboxId: alpha.id, host: 'alpha.test', count: '1' }
const other = { sandboxId: beta.id, host: 'beta.test', count: '1' }
const sources: Source[] = []
class Source extends EventTarget {
  constructor(readonly url: string) { super(); sources.push(this) }
  close = vi.fn()
  send(event: string, payload: unknown) {
    this.dispatchEvent(new MessageEvent(event, { data: JSON.stringify(payload) }))
  }
}

enableAutoUnmount(afterEach)
beforeEach(() => {
  sources.length = 0
  vi.stubGlobal('EventSource', Source)
  vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => cb(0))
  vi.stubGlobal('fetch', vi.fn(async () => Response.json({})))
  applySnapshot({ sandboxes: [alpha, beta] })
})
afterEach(() => {
  resetStats()
  vi.unstubAllGlobals()
})

it('scopes the snapshot, live entries, counts, filters and drawer to the current sandbox', async () => {
  const w = mount(SandboxDetailView, { props: { name: alpha.id, tab: 'network' } })
  expect(w.get('#sb-title').text()).toBe(alpha.name)
  expect(w.get('#tab-network').attributes('aria-selected')).toBe('true')
  expect(w.find('#panel-network select').exists()).toBe(false)
  const first = sources[0]!
  expect(new URL(first.url, location.origin).searchParams.get('sandbox')).toBe(alpha.id)
  first.send('snapshot', { entries: [blocked, other] })
  first.send('entry', { ...other, host: 'ignored.test' })
  first.send('entry', { ...blocked, allowed: true, host: 'allowed.test' })
  await nextTick()
  expect(w.get('.count').text()).toBe('2 of 2')
  expect(w.get('[aria-label="Verdict"]').text()).toContain('Blocked 1')
  expect(w.text()).not.toMatch(/beta.test|ignored.test/)
  await w.get('input[type="search"]').setValue('alpha.test')
  expect(w.get('.count').text()).toBe('1 of 2')
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('alpha.test')

  await w.setProps({ name: beta.name })
  expect(first.close).toHaveBeenCalledOnce()
  expect(w.get('dialog').text()).not.toContain('alpha.test')
  const second = sources[1]!
  expect(new URL(second.url, location.origin).searchParams.get('sandbox')).toBe(beta.id)
  second.send('snapshot', { entries: [other] })
  first.send('entry', blocked)
  await nextTick()
  expect(w.text()).toContain('beta.test')
  expect(w.text()).not.toContain('alpha.test')
  second.send('snapshot', {})
  await nextTick()
  expect(w.text()).toContain('No connections yet')
})

it('applies rules only to this sandbox even when it uses a shared policy', async () => {
  const w = mount(NetworkView, { props: { sandboxId: alpha.id } })
  sources[0]!.send('snapshot', { entries: [blocked] })
  await nextTick()
  await w.get('tbody button').trigger('click')
  const { pending, answer } = useConfirmState()
  expect(pending.value?.message).toContain('alpha only')
  answer(true)
  await flushPromises()
  const [url, init] = vi.mocked(fetch).mock.calls[0]!
  expect(url).toBe('/api/v1/rpc/Policies/AddRules')
  expect(JSON.parse(String(init?.body))).toEqual({
    sandbox: alpha.id, decision: 'DECISION_ALLOW', resources: ['alpha.test'],
  })
})

it('keeps the global network page and sandbox picker available', async () => {
  const w = mount(NetworkView)
  expect(sources[0]!.url).toBe('/api/v1/stream/network?limit=200')
  sources[0]!.send('snapshot', { entries: [blocked, other] })
  await nextTick()
  expect(w.findAll('tbody tr')).toHaveLength(2)
  await w.get('select').setValue(beta.id)
  expect(w.get('tbody').text()).toContain('beta.test')
  expect(w.get('tbody').text()).not.toContain('alpha.test')
  await w.get('tbody button').trigger('click')
  const { pending, answer } = useConfirmState()
  expect(pending.value?.message).toContain('into policy shared')
  answer(true)
  await flushPromises()
  expect(fetch).toHaveBeenCalledExactlyOnceWith('/api/v1/rpc/Policies/AddRules', expect.anything())
  expect(JSON.parse(String(vi.mocked(fetch).mock.calls[0]![1]?.body))).toEqual({
    policy: 'shared', decision: 'DECISION_ALLOW', resources: ['beta.test'],
  })
})
