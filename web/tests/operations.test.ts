import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import CommandPalette from '../src/components/CommandPalette.vue'
import { useConfirmState } from '../src/composables/useConfirm'
import { resetMe } from '../src/composables/useMe'
import { applySnapshot, resetStats } from '../src/composables/useStats'
import ExplorerView from '../src/views/ExplorerView.vue'

vi.mock('../src/composables/useMe', async (original) => ({
  ...await original<typeof import('../src/composables/useMe')>(),
  whenTenantReady: vi.fn(),
}))

afterEach(() => {
  resetStats()
  resetMe()
  vi.unstubAllGlobals()
})

async function palette() {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:all(.*)*', component: { render: () => null } }],
  })
  await router.push('/')
  const w = mount(CommandPalette, { global: { plugins: [router] } })
  window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true }))
  await flushPromises()
  return { w, router }
}

it('filters commands with the keyboard and navigates', async () => {
  resetMe({ mode: 'local' })
  const { w, router } = await palette()
  const input = w.get('input')
  await input.setValue('api exp')
  await input.trigger('keydown.enter')
  await flushPromises()
  expect(router.currentRoute.value.path).toBe('/api')
  w.unmount()
})

it('requires confirmation before a lifecycle action', async () => {
  resetMe({ mode: 'local' })
  applySnapshot({ sandboxes: [{ id: 'one', name: 'demo', state: 'STATE_STOPPED' }] })
  const { w } = await palette()
  await w.get('input').setValue('start demo')
  await w.get('[role=option]').trigger('click')
  await flushPromises()
  const { pending, answer } = useConfirmState()
  expect(pending.value?.title).toBe('Start demo?')
  answer(false)
  w.unmount()
})

it('hides local commands from hosted users', async () => {
  resetMe({ mode: 'hosted', tenant: 'test' })
  const { w } = await palette()
  expect(w.text()).not.toMatch(/Webhooks|Blueprints|Audit log/)
  expect(w.text()).toContain('Resources')
  w.unmount()
})

it('executes only valid read requests with the ordinary CSRF guard', async () => {
  const schema = { fields: [], input: 'ListRequest', output: 'ListResponse' }
  const fetcher = vi.fn()
    .mockResolvedValueOnce(Response.json([
      { service:'Sandboxes', method:'List', mutates:false, schema },
      { service:'Sandboxes', method:'Stop', mutates:true, schema },
    ]))
    .mockResolvedValueOnce(Response.json({ sandboxes: [{ name:'demo' }] }))
  vi.stubGlobal('fetch', fetcher)
  const w = mount(ExplorerView)
  await flushPromises()
  await w.get('textarea').setValue('[]')
  await w.get('.btn-primary').trigger('click')
  expect(w.get('[role=alert]').text()).toContain('object')
  expect(fetcher).toHaveBeenCalledTimes(1)
  await w.get('textarea').setValue('{}')
  await w.get('.btn-primary').trigger('click')
  await flushPromises()
  expect(fetcher).toHaveBeenLastCalledWith('/api/v1/rpc/Sandboxes/List', expect.objectContaining({
    method:'POST', body:'{}', credentials:'same-origin', headers:expect.objectContaining({ 'X-SBX-Request':'1' }),
  }))
  expect(w.get('pre').text()).toContain('demo')
  await w.findAll('.methods button')[1]!.trigger('click')
  expect(w.find('textarea').exists()).toBe(false)
  expect(w.find('.btn-primary').exists()).toBe(false)
  w.unmount()
})
