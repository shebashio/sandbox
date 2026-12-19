import { mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import { expect, it, vi } from 'vitest'
import { applySnapshot, resetStats } from '../src/composables/useStats'
import ResourcesView from '../src/views/ResourcesView.vue'

vi.mock('../src/composables/useMe', () => ({ whenTenantReady: vi.fn() }))

it('bounds readings, clears on switch and ignores stale snapshots', async () => {
  const sources: EventTarget[] = []
  class Source extends EventTarget {
    constructor(readonly url: string) { super(); sources.push(this) }
    close() {}
  }
  vi.stubGlobal('EventSource', Source)
  applySnapshot({ sandboxes: [{ id: 'a', name: 'A' }, { id: 'b', name: 'B' }] })
  const wrapper = mount(ResourcesView)
  try {
    const data = JSON.stringify({ sandboxId: 'a', samples: Array(121).fill({
      timestampMs: 123, cpuPercent: 42, memoryUsedBytes: 1024, memoryTotalBytes: 2048,
      network: { events: 7, bytesUp: 128, bytesDown: 256 },
    }) })
    const send = () => sources[0]?.dispatchEvent(new MessageEvent('snapshot', { data }))
    send()
    await nextTick()
    expect(wrapper.find('.bars').findAll('span')).toHaveLength(120)
    expect(wrapper.text()).toContain('42%')
    expect(wrapper.text()).toContain('256 B')
    await wrapper.get('select').setValue('b')
    send()
    await nextTick()
    expect(wrapper.findAll('.bars span')).toHaveLength(0)
    expect(sources[1]).toMatchObject({ url: '/api/v1/stream/history?sandbox=b' })
  } finally {
    wrapper.unmount()
    resetStats()
    vi.unstubAllGlobals()
  }
})
