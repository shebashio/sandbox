import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import AuditView from '../src/views/AuditView.vue'

afterEach(() => vi.unstubAllGlobals())

it('searches with CSRF protection, pages using submitted filters and clears stale results on failure', async () => {
  const page = {
    entries: [{ seq: 3, kind: 'sandbox.exec', level: 'INFO', ts: '2026-01-01T00:00:00Z', sandbox: 'abc' }],
    verified_records: 2, from_genesis: false, next_before: 3,
  }
  const fetchMock = vi.fn()
    .mockResolvedValueOnce(Response.json(page))
    .mockResolvedValueOnce(Response.json(page))
    .mockResolvedValueOnce(Response.json({ message: 'Verification failed' }, { status: 500 }))
  vi.stubGlobal('fetch', fetchMock)
  const view = mount(AuditView)
  await flushPromises()
  expect(view.text()).toContain('Earlier history is missing')
  expect(view.text()).toContain('sandbox.exec')
  await view.get('input').setValue('exec')
  await view.get('form').trigger('submit')
  await flushPromises()
  await view.get('input').setValue('unsent')
  await view.get('button[type="button"]').trigger('click')
  await flushPromises()
  const [url, init] = fetchMock.mock.calls[2]!
  expect(url).toBe('/api/v1/audit/search')
  expect(init.method).toBe('POST')
  expect(init.headers['X-SBX-Request']).toBe('1')
  expect(JSON.parse(init.body)).toMatchObject({ q: 'exec', before: 3 })
  expect(view.get('[role="alert"]').text()).toContain('Verification failed')
  expect(view.find('table').exists()).toBe(false)
  view.unmount()
})
