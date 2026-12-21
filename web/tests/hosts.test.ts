import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import HostsView from '../src/views/HostsView.vue'
import { registry } from '../src/api/hosts'
import { parseTarget } from '../src/api/target'
import { useConfirmState } from '../src/composables/useConfirm'

const host = { name: 'build-west', generation: 'a1'.repeat(16), profile: 'lab' }
const base = `/fleet/${host.name}/${host.generation}/`
const api = `/api/v1/hosts/${host.name}/${host.generation}`

afterEach(() => {
  registry.value = undefined
  history.replaceState(null, '', '/')
  vi.unstubAllGlobals()
  vi.resetModules()
})

it('rejects malformed fleet links instead of defaulting to local', () => {
  expect(parseTarget('/hosts')).toBeNull()
  for (const path of ['/fleet', '/fleet/x/', '/fleet/x/short', base.replace('build-west', 'local'),
    base.replace('build-west', 'a%2Fb'), '/%66leet/x', '/fleet//x', '/Fleet/x', '/fleet/%']) {
    expect(parseTarget(path)).toBe('invalid')
  }
})

it('registers only an approved profile, probes and confirms generation-specific removal', async () => {
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ hosts: [], profiles: ['lab'] }))
    .mockResolvedValueOnce(Response.json(host))
    .mockResolvedValueOnce(Response.json({ ok: true, version: '1.2.3' }))
    .mockResolvedValueOnce(new Response(null, { status: 204 }))
  vi.stubGlobal('fetch', fetch)
  const page = mount(HostsView)
  await flushPromises()
  expect(page.findAll('option').map(o => o.text())).toEqual(['lab'])
  await page.get('input').setValue(host.name)
  await page.get('form').trigger('submit')
  await flushPromises()
  expect(fetch).toHaveBeenCalledWith('/api/v1/hosts', expect.objectContaining({
    method: 'POST', body: JSON.stringify({ name: host.name, profile: host.profile }),
  }))
  expect(page.get('a').attributes('href')).toBe(base)
  const [probe, forget] = page.findAll('li button')
  await probe!.trigger('click')
  await flushPromises()
  expect(fetch).toHaveBeenCalledWith(api + '/probe', expect.objectContaining({ method: 'POST', body: '{}' }))
  expect(page.text()).toContain('1.2.3')
  await forget!.trigger('click')
  expect(fetch).toHaveBeenCalledTimes(3)
  useConfirmState().answer(true)
  await flushPromises()
  expect(fetch).toHaveBeenCalledWith(api, expect.objectContaining({ method: 'DELETE' }))
  expect(page.find('li').exists()).toBe(false)
  page.unmount()
})

it('pins browser history, commands and transports to the bookmarked registration', async () => {
  vi.resetModules()
  history.replaceState(null, '', base + 'resources')
  const fetch = vi.fn(async (_url: string) => Response.json({}))
  vi.stubGlobal('fetch', fetch)
  const { makeRouter } = await import('../src/router')
  const router = makeRouter()
  expect(router.resolve('/network').href).toBe(base + 'network')
  router.options.history.destroy()
  const { listCommand } = await import('../src/lib/fleet')
  expect(listCommand({})).toBe(`sbx --host build-west --host-generation ${host.generation} ls`)
  const { rpc, request } = await import('../src/api/client')
  await rpc('Sandboxes', 'List')
  for (const path of ['me', 'methods', 'blueprints']) await request('GET', '/api/v1/' + path)
  expect(fetch.mock.calls.map(call => call[0])).toEqual([
    api + '/rpc/Sandboxes/List', '/api/v1/me', '/api/v1/methods', '/api/v1/blueprints',
  ])
  const { terminalUrl } = await import('../src/api/terminal')
  expect(terminalUrl({ protocol: 'https:', host: 'controller' }, 'demo', 'shell', 80, 24))
    .toContain('wss://controller' + api + '/terminal/demo?')
  const urls: string[] = []
  vi.stubGlobal('EventSource', class {
    constructor(url: string) { urls.push(url) }
    close() {}
    addEventListener() {}
  })
  const { EventStream } = await import('../src/api/sse')
  const stream = new EventStream({})
  stream.open('/api/v1/stream/stats')
  stream.reconnect()
  stream.close()
  expect(urls).toEqual([api + '/stream/stats', api + '/stream/stats'])
  const { resetMe } = await import('../src/composables/useMe')
  resetMe({ mode: 'local' })
  const { useNavigation } = await import('../src/composables/useNavigation')
  const links = useNavigation().value.map(n => n.to)
  for (const path of ['/hosts', '/audit', '/hooks', '/secrets']) expect(links).not.toContain(path)
})

it('blocks a hosted fleet bookmark before registry or daemon access', async () => {
  vi.resetModules()
  history.replaceState(null, '', base)
  document.body.innerHTML = '<div id="app"></div>'
  const fetch = vi.fn(async () => Response.json({ mode: 'hosted' }))
  vi.stubGlobal('fetch', fetch)
  await import('../src/main')
  expect(fetch).toHaveBeenCalledTimes(1)
  expect(fetch).toHaveBeenCalledWith('/api/v1/me', expect.anything())
  expect(document.body.textContent).toContain('require a local controller')
})

it('never opens a replacement host from an old bookmark', async () => {
  vi.resetModules()
  history.replaceState(null, '', base + 'sandboxes/demo/terminal')
  document.body.innerHTML = '<div id="app"></div>'
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ mode: 'local' }))
    .mockResolvedValueOnce(Response.json({ hosts: [{ ...host, generation: 'b'.repeat(32) }], profiles: ['lab'] }))
  vi.stubGlobal('fetch', fetch)
  await import('../src/main')
  expect(fetch.mock.calls.map(call => call[0])).toEqual(['/api/v1/me', '/api/v1/hosts'])
  expect(document.body.textContent).toContain('no longer available')
  expect(document.querySelector('a')?.getAttribute('href')).toBe('/')
})

it('isolates concurrent probes and replaces only the failed result on retry', async () => {
  const east = { ...host, name: 'build-east', generation: 'b'.repeat(32) }
  let finish!: (response: Response) => void
  const pending = new Promise<Response>(resolve => { finish = resolve })
  const fetch = vi.fn()
    .mockResolvedValueOnce(Response.json({ hosts: [host, east], profiles: ['lab'] }))
    .mockReturnValueOnce(pending)
    .mockResolvedValueOnce(Response.json({ ok: true, version: '2.0', driver: 'kvm' }))
    .mockResolvedValueOnce(Response.json({ ok: true, version: '1.7', driver: 'vz' }))
  vi.stubGlobal('fetch', fetch)
  const page = mount(HostsView)
  await flushPromises()
  const [westRow, eastRow] = page.findAll('li')
  const westProbe = westRow!.get('button')
  await westProbe.trigger('click')
  expect(westProbe.attributes('disabled')).toBeDefined()
  expect(westRow!.text()).toContain('Probing…')
  await eastRow!.get('button').trigger('click')
  await flushPromises()
  expect(eastRow!.text()).toContain('Version 2.0 · Driver kvm')
  finish(Response.json({ message: 'SSH unavailable' }, { status: 503 }))
  await flushPromises()
  expect(westRow!.text()).toContain('SSH unavailable')
  expect(westProbe.text()).toBe('Retry probe')
  expect(eastRow!.text()).not.toContain('SSH unavailable')
  await westProbe.trigger('click')
  await flushPromises()
  expect(fetch).toHaveBeenLastCalledWith(api + '/probe', expect.objectContaining({ method: 'POST' }))
  expect(westRow!.text()).toContain('Version 1.7 · Driver vz')
  expect(westRow!.text()).not.toContain('SSH unavailable')
  expect(westProbe.text()).toBe('Probe')
  expect(eastRow!.text()).toContain('Version 2.0 · Driver kvm')
  page.unmount()
})

it('never generates local commands for an invalid fleet address', async () => {
  history.replaceState(null, '', '/fleet/build-west/bad/')
  vi.resetModules()
  const { hostCommand, listCommand } = await import('../src/lib/fleet')
  expect(() => hostCommand('doctor')).toThrow('Invalid fleet address')
  expect(() => listCommand({})).toThrow('Invalid fleet address')
})

it('scopes diagnostics and quoted CLI filters to the host in this tab', async () => {
  history.replaceState(null, '', base + 'system')
  vi.resetModules()
  const { hostCommand, listCommand } = await import('../src/lib/fleet')
  expect(hostCommand('doctor')).toBe(`sbx --host build-west --host-generation ${host.generation} doctor`)
  expect(listCommand({ search: '; sbx ls' })).toBe(`sbx --host build-west --host-generation ${host.generation} ls --search='; sbx ls'`)
})
