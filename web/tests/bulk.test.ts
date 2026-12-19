import { flushPromises, mount } from '@vue/test-utils'
import { expect, it, vi } from 'vitest'
import { rpc } from '../src/api/client'
import BulkActions from '../src/components/BulkActions.vue'
import { useConfirmState } from '../src/composables/useConfirm'

vi.mock('../src/api/client', () => ({ rpc: vi.fn() }))

it('confirms exact IDs and keeps only failed targets selected', async () => {
  const ids = ['123456abcdef', 'abcdef123456']
  const w = mount(BulkActions, { props: { rows: ids.map(id => ({ id })), selected: ids, pending: false } })
  const { pending, answer } = useConfirmState()
  const stop = w.findAll('button').find(b => b.text() === 'Stop')!
  await stop.trigger('click')
  expect(pending.value?.detail).toContain(ids[1])
  answer(false)
  await flushPromises()
  expect(rpc).not.toHaveBeenCalled()
  vi.mocked(rpc).mockResolvedValue({ results: [
    { id: ids[0], ok: true }, { id: ids[1], ok: false, message: 'Denied' },
  ] })
  await stop.trigger('click')
  answer(true)
  await flushPromises()
  expect(rpc).toHaveBeenCalledWith('Sandboxes', 'Bulk', { action: 'stop', ids })
  expect(w.text()).toContain('Succeeded')
  expect(w.text()).toContain('Denied')
  expect(w.emitted('update:selected')).toEqual([[[ids[1]]]])
  w.unmount()
})
