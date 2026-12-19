import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import HooksView from '../src/views/HooksView.vue'

afterEach(() => vi.unstubAllGlobals())

it('loads without enabling, clears the endpoint, and supports forgetting it', async () => {
  const disabled = { enabled: false, host: null }
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json(disabled))
    .mockResolvedValueOnce(Response.json({ enabled: true, host: 'hooks.example.org' }))
    .mockResolvedValueOnce(Response.json(disabled))
  vi.stubGlobal('fetch', fetchMock)
  const view = mount(HooksView)
  await flushPromises()
  expect(fetchMock).toHaveBeenCalledTimes(1)
  expect(view.text()).toContain('Disabled')
  const url = 'https://hooks.example.org/private'
  await view.get('input').setValue(url)
  await view.get('form').trigger('submit')
  await flushPromises()
  expect(fetchMock).toHaveBeenCalledWith('/api/v1/hooks', expect.objectContaining({
    method: 'PUT', headers: expect.objectContaining({ 'X-SBX-Request': '1' }),
    body: JSON.stringify({ enabled: true, url }),
  }))
  expect(view.get('input').element.value).toBe('')
  expect(view.text()).toContain('Enabled for hooks.example.org')
  await view.get('button[type="button"]').trigger('click')
  await flushPromises()
  expect(fetchMock.mock.calls[2]?.[1].body).toBe('{"enabled":false}')
  expect(view.text()).toContain('Disabled')
  view.unmount()
})
