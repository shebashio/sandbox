import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import App from '../src/App.vue'
import type { Cluster, ClusterSandbox, Operation } from '../src/api/kubernetes'
import { resetSessionState } from '../src/api/session'
import { useConfirmState } from '../src/composables/useConfirm'
import { resetMe } from '../src/composables/useMe'
import { applySnapshot, resetStats } from '../src/composables/useStats'
import { routes } from '../src/router'

const portal = { mode: 'hosted', tenant: 't1', standalone: true } as const
const cluster: Cluster = { name: 'workbench', role: 'operator' }
const guest: ClusterSandbox = { id: '1'.repeat(32), name: 'dev', state: 'stopped', createdAt: 100 }
const op: Operation = { id: 'a'.repeat(32), sandboxId: guest.id, action: 'start', state: 'running',
  message: 'Waiting for guest agent', createdAt: 110 }
const box = { id: 'abc123456def', name: 'dev', state: 'STATE_STOPPED', cpus: 2, memoryMib: '2048',
  createdAtUnix: '100', template: 'base', policy: 'default' } as const
const registration = 'a'.repeat(32)
const ssh = '/fleet/workbench/' + registration + '/'
const kube = '/api/v1/kubernetes'
const policyGet = '/api/v1/rpc/Policies/Get?cluster=workbench'
const emptyPolicy = { name: 'deny-all', builtin: true, rules: [] }
const card = 'article[data-target="kubernetes:workbench"]'
const picker = 'dialog[open] [data-target="kubernetes:workbench"]'
const templates = ['base', 'gemini']
const upgraded = {
  capacity: 3, available: 0, retention: 'workspace', template: 'ubuntu-24.04', templates,
  policy: 'agent-https', saveMode: 'disk', operations: [],
}
const list = (sandboxes: ClusterSandbox[], operations: Operation[] = [], choices?: string[]) => Response.json({
  sandboxes, operations, capacity: 2, retention: 'workspace', template: 'ubuntu-24.04', templates: choices, policy: 'deny-all',
})

enableAutoUnmount(afterEach)
afterEach(() => {
  useConfirmState().answer(false)
  resetMe()
  resetSessionState()
  resetStats()
  sessionStorage.clear()
  vi.restoreAllMocks()
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

async function render(fetch: typeof window.fetch, path = '/') {
  vi.stubGlobal('fetch', fetch)
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(path)
  const w = mount(App, { attachTo: document.body, global: { plugins: [router] } })
  await flushPromises()
  return { w, router }
}

it('waits for identity and never opens host APIs, streams or local routes in standalone', async () => {
  let identify!: (response: Response) => void
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null)
  const stream = vi.fn()
  vi.stubGlobal('EventSource', stream)
  const fetch = vi.fn<typeof window.fetch>(async url => {
    if (url === '/api/v1/me') return new Promise(resolve => { identify = resolve })
    if (url === kube) return Response.json({ clusters: [{ ...cluster, role: 'viewer' }] })
    return list([guest])
  })
  const { w, router } = await render(fetch)
  expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/api/v1/me'])
  identify(Response.json(portal))
  await flushPromises()
  expect(w.get(card).text()).toContain('dev')
  expect(w.findAll('#sidebar .nav-link').map(link => link.text())).toEqual(['Sandboxes', 'Kubernetes', 'Operations', 'Network', 'Activity'])
  expect(w.get('#sidebar .nav-link[aria-current="page"]').text()).toBe('Sandboxes')
  await w.get('[aria-controls="sidebar"]').trigger('click')
  expect(w.get('#sidebar').classes()).toContain('open')
  await w.get('.shell').trigger('keydown', { key: 'Escape' })
  expect(w.get('#sidebar').classes()).not.toContain('open')
  expect(w.find('.topbar, [data-testid=new-sandbox], input[type=checkbox], [data-testid=kube-start]').exists()).toBe(false)
  expect(w.text()).not.toContain('CLI & API')
  for (const path of ['/inventory', '/hosts', '/secrets', '/system', '/sandboxes/dev/terminal', '/api']) {
    await router.push(path)
    await flushPromises()
    expect(w.text()).toContain('Page not found')
  }
  expect(stream).not.toHaveBeenCalled()
  expect(fetch.mock.calls.map(([url]) => url)).toEqual(['/api/v1/me', kube, kube + '/workbench'])
})

function recordStreams() {
  const streams: (EventTarget & { url: string; close: ReturnType<typeof vi.fn> })[] = []
  vi.stubGlobal('EventSource', class extends EventTarget {
    close = vi.fn()
    constructor(readonly url: string) { super(); streams.push(this) }
  })
  return streams
}

it('opens effective rules directly from Overview when a base sandbox has overrides and no traffic', async () => {
  resetMe(portal)
  const streams = recordStreams()
  const fetch = vi.fn<typeof window.fetch>(async url => {
    if (url === kube) return Response.json({ clusters: [cluster] })
    if (url === kube + '/workbench') return Response.json({ ...upgraded, sandboxes: [
      { ...guest, state: 'running', template: 'base', policy: 'deny-all', saveMode: 'disk' },
    ] })
    if (url === policyGet) return Response.json({ ...emptyPolicy, rules: [
      { id: 'd'.repeat(32), sandboxId: guest.id, sandboxName: guest.name, origin: 'added', decision: 'DECISION_ALLOW', resource: 'github.com' },
    ] })
    throw new Error('Unexpected request')
  })
  const { w, router } = await render(fetch, '/sandboxes/' + guest.id + '?cluster=workbench')
  await vi.dynamicImportSettled()
  await flushPromises()
  const policy = w.get('#panel-overview .policy')
  expect(policy.text()).toContain('1 allow · 0 deny')
  expect(policy.text()).not.toContain('offline')
  await policy.get('a').trigger('click')
  await flushPromises()
  expect(router.currentRoute.value.fullPath).toBe('/sandboxes/' + guest.id + '/network?cluster=workbench#network-rules')
  expect(w.get('#network-rules [aria-expanded]').attributes('aria-expanded')).toBe('true')
  expect(w.get('#sandbox-rules').text()).toContain('github.com:443')
  expect(streams).toHaveLength(1)
  expect(fetch.mock.calls.filter(([url]) => url === policyGet).map(([, init]) => JSON.parse(String(init?.body))))
    .toEqual([{ sandbox: guest.id }, { sandbox: guest.id }])
})

it('shares the operator confirmation across the sandbox tab and cluster page and drops it on revocation', async () => {
  resetMe(portal)
  const streams = recordStreams()
  let role = 'operator'
  const endpoint = '/api/v1/rpc/Policies/AddRules?cluster=workbench'
  const entry = { sandboxId: guest.id, sandboxName: guest.name, host: 'github.com', port: 443, allowed: true }
  const override = { id: 'c'.repeat(32), sandboxId: guest.id, sandboxName: guest.name, origin: 'added', decision: 'DECISION_DENY', resource: entry.host }
  let blocked = false
  const snapshot = () => streams.at(-1)!.dispatchEvent(new MessageEvent('snapshot', {
    data: JSON.stringify({ entries: [entry] }),
  }))
  const fetch = vi.fn<typeof window.fetch>(async url => {
    if (url === kube) return Response.json({ clusters: [{ ...cluster, role }] })
    if (url === kube + '/workbench') return Response.json({ ...upgraded, sandboxes: [
      { ...guest, state: 'running', template: 'base', policy: 'deny-all', saveMode: 'disk' },
    ] })
    if (url === policyGet) return Response.json({ ...emptyPolicy, rules: blocked ? [override] : [] })
    if (url === endpoint) {
      blocked = true
      return Response.json({ rules: [override] })
    }
    throw new Error('Unexpected request')
  })
  const { w, router } = await render(fetch, '/sandboxes/' + guest.id + '/network?cluster=workbench')
  await vi.dynamicImportSettled()
  await flushPromises()
  snapshot()
  await flushPromises()
  await w.get('#panel-network tbody button').trigger('click')
  await flushPromises()
  const dialog = w.get('dialog[open]')
  expect(dialog.text()).toContain('Block host?')
  expect(dialog.text()).toContain('github.com')
  await dialog.get('.btn-danger-solid').trigger('click')
  await flushPromises()
  expect(w.get('#network-rules').text()).toContain('0 allow · 1 deny')
  expect(w.get('#panel-network tbody .verdict').text()).toBe('allow')
  expect(fetch.mock.calls.filter(([url]) => url === policyGet)).toHaveLength(2)
  const edits = () => fetch.mock.calls.filter(([url]) => url === endpoint)
  expect(edits()).toHaveLength(1)
  expect(JSON.parse(String(edits()[0]![1]?.body))).toEqual({
    sandbox: guest.id, decision: 'DECISION_DENY', resources: [entry.host],
  })
  await router.push('/network?cluster=workbench')
  await flushPromises()
  snapshot()
  await flushPromises()
  await w.get('tbody button').trigger('click')
  expect(useConfirmState().pending.value?.detail).toBe(entry.host)
  role = 'viewer'
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  expect(useConfirmState().pending.value).toBeNull()
  snapshot()
  await flushPromises()
  expect(w.text()).toContain('Only cluster operators')
  expect(w.find('tbody button').exists()).toBe(false)
  await w.get('tbody tr').trigger('click')
  expect(w.find('.drawer-actions').exists()).toBe(false)
  expect(edits()).toHaveLength(1)
})

it('pins standalone network access, closes revoked streams and never substitutes another cluster', async () => {
  resetMe(portal)
  const east = { ...cluster, name: 'east', role: 'viewer' }
  let clusters = [east, cluster]
  const streams = recordStreams()
  const fetch = vi.fn<typeof window.fetch>(async () => Response.json({ clusters }))
  const { w, router } = await render(fetch, '/network')
  expect(w.text()).toContain('Choose a cluster')
  expect(streams).toHaveLength(0)
  await router.push('/network?cluster=workbench')
  expect(streams[0]?.url).toBe('/api/v1/stream/network?limit=200&cluster=workbench')
  await w.get('select[aria-label=Cluster]').setValue('east')
  await flushPromises()
  expect(streams[0]!.close).toHaveBeenCalledOnce()
  expect(streams[1]?.url).toBe('/api/v1/stream/network?limit=200&cluster=east')
  clusters = [cluster]
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  expect(streams[1]!.close).toHaveBeenCalledOnce()
  expect(w.text()).toContain('Cluster unavailable')
  for (const path of ['/network?cluster=', '/network?cluster=east&cluster=workbench',
    '/sandboxes/' + guest.id + '/network?cluster=east', '/kubernetes?sandbox=' + guest.id + '&tab=network']) {
    await router.push(path)
    await flushPromises()
    expect(w.find('#net-title, #panel-network').exists()).toBe(false)
  }
  expect(streams).toHaveLength(2)
  await router.push('/kubernetes?view=network')
  await flushPromises()
  expect(router.currentRoute.value.fullPath).toBe('/network?cluster=workbench')
  expect(streams[2]?.url).toBe('/api/v1/stream/network?limit=200&cluster=workbench')
  expect(fetch.mock.calls.every(([url]) => url === kube)).toBe(true)
})

it('uses only the guest network stream on old and canonical links and preserves the hidden terminal', async () => {
  resetMe(portal)
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const streams = recordStreams()
  const actions: string[] = []
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === policyGet) return Response.json(emptyPolicy)
    if (url === kube) return Response.json({ clusters: [cluster] })
    actions.push(JSON.parse(String(init?.body)).action)
    return list([{ ...guest, state: 'running' }])
  })
  const { w, router } = await render(fetch, '/kubernetes?cluster=workbench&sandbox=' + guest.id + '&view=network')
  await vi.dynamicImportSettled()
  await flushPromises()
  const path = '/sandboxes/' + guest.id + '/network?cluster=workbench'
  const url = '/api/v1/stream/network?limit=200&sandbox=' + guest.id + '&cluster=workbench'
  expect(router.currentRoute.value.fullPath).toBe(path)
  expect(streams.map(s => s.url)).toEqual([url])
  await vi.advanceTimersByTimeAsync(11000)
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  expect(streams[0]!.close).toHaveBeenCalledOnce()
  const command = w.get('#kube-command')
  await command.setValue('pwd')
  await w.get('#tab-network').trigger('click')
  await flushPromises()
  expect(w.get('#panel-terminal').isVisible()).toBe(false)
  expect(w.get('#kube-command').element).toBe(command.element)
  expect(router.currentRoute.value.fullPath).toBe(path)
  expect(streams.map(s => s.url)).toEqual([url, url])
  await vi.advanceTimersByTimeAsync(11000)
  expect(actions.length).toBeGreaterThan(0)
  expect(actions.every(action => action === 'list')).toBe(true)
  await router.push('/sandboxes/dev/network?cluster=workbench')
  await flushPromises()
  expect(w.text()).toContain('Sandbox unavailable')
  expect(streams[1]!.close).toHaveBeenCalledOnce()
  expect(streams).toHaveLength(2)
  expect(fetch.mock.calls.every(([url]) => url === kube || url === kube + '/workbench' || url === policyGet)).toBe(true)
})

it('links standalone monitoring to the full network page and operations to canonical guest details', async () => {
  resetMe(portal)
  const streams = recordStreams()
  const other = { ...guest, id: '2'.repeat(32), name: 'other' }
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === policyGet) return Response.json(emptyPolicy)
    if (url === kube) return Response.json({ clusters: [cluster] })
    const body = JSON.parse(String(init?.body))
    if (body.action === 'events') return Response.json({ events: [
      { at: 123, kind: 'network', message: 'Denied DNS lookup' },
      { at: 122, kind: 'exec', message: 'Command exited 0' },
    ] })
    return list([other, { ...guest, state: 'running' }], [op])
  })
  const { w, router } = await render(fetch, '/kubernetes?cluster=workbench&sandbox=' + guest.id)
  await vi.dynamicImportSettled()
  expect(router.currentRoute.value.fullPath).toBe('/sandboxes/' + guest.id + '?cluster=workbench')
  async function navigate(label: string) {
    const link = w.findAll('#sidebar .nav-link').find(a => a.text() === label)!
    await router.push(link.element.getAttribute('href')!)
    await flushPromises()
    expect(w.get('#sidebar .nav-link[aria-current=page]').text()).toBe(label)
    expect(router.currentRoute.value.query.cluster).toBe('workbench')
  }
  await navigate('Network')
  expect(router.currentRoute.value.fullPath).toBe('/network?cluster=workbench')
  expect(streams.map(s => s.url)).toEqual(['/api/v1/stream/network?limit=200&cluster=workbench'])
  expect(w.get('#net-title').text()).toBe('Network')
  expect(w.find('#kube-selected').exists()).toBe(false)
  expect(w.text()).not.toContain('Denied DNS lookup')
  expect(w.text()).not.toContain('Command exited')
  expect(w.find('#kube-command, [data-testid=kube-stop], [data-testid=kube-new]').exists()).toBe(false)
  await navigate('Activity')
  expect(w.text()).toContain('Command exited 0')
  expect(w.text()).not.toContain('Denied DNS lookup')
  await navigate('Operations')
  expect(w.get('[data-testid=kube-operations]').text()).toContain(op.message)
  expect(w.find('#kube-selected').exists()).toBe(false)
  const link = w.get('[data-testid=kube-operations] a')
  expect(link.attributes('href')).toBe('/sandboxes/' + guest.id + '?cluster=workbench')
  await router.push(link.attributes('href')!)
  await flushPromises()
  expect(w.get('#kube-selected').text()).toBe('dev')
  expect(w.get('#tab-overview').attributes('aria-selected')).toBe('true')
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  expect(w.find('#kube-command').exists()).toBe(true)
  expect(fetch.mock.calls.every(([url]) => url === kube || url === kube + '/workbench' || url === policyGet)).toBe(true)
})

it('keeps same-name local, SSH and cluster guests distinct in both layouts and in the creation picker', async () => {
  resetMe({ mode: 'local' })
  const fetch = vi.fn<typeof window.fetch>(async url => {
    if (url === '/api/v1/fleet/sandboxes') return Response.json({ hosts: [
      { name: 'local', generation: null, error: null, sandboxes: [box] },
      { name: 'workbench', generation: registration, error: null, sandboxes: [box] },
    ] })
    if (url === kube) return Response.json({ clusters: [cluster, { ...cluster, name: 'east', role: 'viewer' }] })
    if (String(url).startsWith(kube + '/')) return list([guest])
    if (url === '/api/v1/hosts') return Response.json({ hosts: [], profiles: [] })
    return Response.json({})
  })
  const { w } = await render(fetch)
  expect(w.findAll('article')).toHaveLength(4)
  applySnapshot({ sandboxes: [{ ...box, workspace: '/local/private' }] })
  await flushPromises()
  expect(w.findAll('article')).toHaveLength(4)
  expect(w.findAll('input[type=checkbox]')).toHaveLength(1)
  expect(w.find('nav a[href="/inventory"],nav a[href="/kubernetes"]').exists()).toBe(false)
  const host = w.get('article[data-target="' + ssh + '"]')
  expect(host.text()).not.toContain('/local/private')
  expect(host.get('h2 a').attributes('href')).toBe(ssh + 'sandboxes/' + box.id)
  expect(w.get(card + ' h2 a').attributes('href')).toBe('/sandboxes/' + guest.id + '?cluster=workbench')
  expect(w.find('[data-target="kubernetes:east"] [data-testid=kube-start]').exists()).toBe(false)
  await host.get('[data-testid=ssh-start]').trigger('click')
  await flushPromises()
  expect(fetch).toHaveBeenCalledWith('/api/v1/hosts/workbench/' + registration + '/rpc/Sandboxes/Start',
    expect.objectContaining({ method: 'POST', body: JSON.stringify({ sandbox: box.id }) }))
  expect(fetch.mock.calls.some(([url]) => url === '/api/v1/rpc/Sandboxes/Start')).toBe(false)
  await w.get('[aria-label="list view"]').trigger('click')
  expect(w.findAll('tbody tr')).toHaveLength(4)
  expect(w.findAll('tbody input[type=checkbox]')).toHaveLength(1)
  await w.get('[aria-label="Filter by target"]').setValue('kubernetes:workbench')
  expect(w.findAll('tbody tr')).toHaveLength(1)
  expect(w.find('tbody [data-testid=kube-start]').exists()).toBe(true)
  expect(w.find('tbody [title=Remove]').exists()).toBe(false)
  await w.get('[data-testid=new-sandbox]').trigger('click')
  expect(w.get('dialog[open] a').attributes('href')).toBe(ssh + '?new=1')
  expect(w.get('dialog[open] [data-target="kubernetes:east"]').attributes('disabled')).toBeDefined()
  expect(w.get(picker).attributes('disabled')).toBeUndefined()
  await w.get('dialog[open] [data-target=current]').trigger('click')
  await flushPromises()
  expect(w.find('#new-sandbox').exists()).toBe(true)
})

it('runs start and cold stop on the selected cluster in place and polls actual boot progress', async () => {
  resetMe(portal)
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  let polls = 0
  let state = guest.state
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === kube) return Response.json({ clusters: [{ ...cluster, name: 'east' }, cluster] })
    if (url !== kube + '/workbench') return list([guest])
    const { action } = JSON.parse(String(init?.body))
    if (action === 'start') {
      state = 'starting'
      return Response.json(op)
    }
    if (action === 'operation') {
      if (++polls === 1) return Response.json(op)
      state = 'running'
      return Response.json({ ...op, state: 'succeeded', message: 'Ready' })
    }
    if (action === 'stop') {
      state = 'stopped'
      return Response.json({ ...op, id: 'b'.repeat(32), action, state: 'succeeded', message: 'Stopped' })
    }
    return list([{ ...guest, state }], state === 'starting' ? [op] : [])
  })
  const { w, router } = await render(fetch)
  await w.get(card + ' [data-testid=kube-start]').trigger('click')
  expect(w.get('dialog[open]').text()).toContain('workbench / ' + guest.id)
  await w.get('dialog[open] .btn-primary').trigger('click')
  await flushPromises()
  expect(w.get(card).text()).toContain('Waiting for guest agent')
  expect(w.get(card).text()).not.toContain('Command')
  await vi.advanceTimersByTimeAsync(2000)
  await flushPromises()
  expect(w.get(card).text()).toContain('Command')
  await w.get(card + ' [data-testid=kube-stop]').trigger('click')
  expect(w.get('dialog[open]').text()).toContain('outside /workspace')
  await w.get('dialog[open] .btn-danger-solid').trigger('click')
  await flushPromises()
  expect(w.get(card).text()).toContain('stopped')
  expect(router.currentRoute.value.fullPath).toBe('/')
  const writes = fetch.mock.calls.filter(([, init]) => String(init?.body).includes('requestId'))
  expect(writes.map(([url, init]) => [url, JSON.parse(String(init?.body))])).toEqual(['start', 'stop'].map(action =>
    [kube + '/workbench', { action, id: guest.id, requestId: expect.stringMatching(/^[a-f0-9]{32}$/) }]))
})

it('creates from the standalone picker and opens the exact guest for events and commands', async () => {
  resetMe(portal)
  const guests: ClusterSandbox[] = [{ ...guest, id: '2'.repeat(32), name: 'other' }]
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === kube) return Response.json({ clusters: [cluster] })
    const { action } = JSON.parse(String(init?.body))
    if (action === 'create') {
      guests.push({ ...guest, state: 'running' })
      return Response.json({ ...op, action, state: 'succeeded', message: 'Ready' })
    }
    if (action === 'events') return Response.json({ events: [{ kind: 'boot', at: 102, message: 'Guest ready' }] })
    if (action === 'exec') return Response.json({ exitCode: 0, output: 'dev-output' })
    return list(guests)
  })
  const { w, router } = await render(fetch)
  await w.get('[data-testid=new-sandbox]').trigger('click')
  expect(w.findAll('dialog[open] [data-target]')).toHaveLength(1)
  await w.get(picker).trigger('click')
  await w.get('#kube-name').setValue('dev')
  await w.get('#kube-create-form').trigger('submit')
  await flushPromises()
  const opened = new Promise<void>(resolve => router.afterEach(() => resolve()))
  await w.get(card + '[data-sandbox-id="' + guest.id + '"] [data-testid=kube-open]').trigger('click')
  await opened
  await flushPromises()
  expect(w.get('#kube-selected').text()).toBe('dev')
  expect(w.find('.roster').exists()).toBe(false)
  expect(w.findAll('[role=tab]').map(t => t.text())).toEqual(['Overview', 'Terminal', 'Logs', 'Activity', 'Network'])
  expect(w.get('#tab-terminal').attributes('aria-selected')).toBe('true')
  await w.get('#tab-logs').trigger('click')
  await flushPromises()
  expect(w.get('#panel-logs').text()).toContain('Guest ready')
  expect(router.currentRoute.value.fullPath).toBe('/sandboxes/' + guest.id + '/logs?cluster=workbench')
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  await w.get('#kube-command').setValue('ls')
  await w.get('[data-testid=kube-exec]').trigger('click')
  await flushPromises()
  expect(w.get('[data-testid=kube-output]').text()).toBe('dev-output')
  expect(fetch.mock.calls.every(([url]) => url === kube || url === kube + '/workbench')).toBe(true)
  const bodies = fetch.mock.calls.filter(([, init]) => init?.body).map(([, init]) => JSON.parse(String(init?.body)))
  expect(bodies.filter(b => b.action !== 'list' && b.action !== 'events')).toEqual([
    { action: 'create', name: 'dev', requestId: expect.stringMatching(/^[a-f0-9]{32}$/) },
    { action: 'exec', id: guest.id, argv: ['sh', '-lc', 'ls'] },
  ])
  expect(bodies.filter(b => b.action === 'events').every(b => b.id === guest.id)).toBe(true)
  await router.push('/kubernetes?cluster=workbench&sandbox=missing')
  await flushPromises()
  expect(w.find('#kube-command').exists()).toBe(false)
})

it('creates an offline agent and follows save and resume in the card and table without a cold boot', async () => {
  resetMe(portal)
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  const writes: object[] = []
  const guests: ClusterSandbox[] = []
  let current: Operation | undefined
  let polls = 0
  const { w } = await render(async (url, init) => {
    if (url === kube) return Response.json({ clusters: [cluster] })
    if (url !== kube + '/workbench') throw new Error('Unexpected route')
    const body = JSON.parse(String(init?.body))
    const { action } = body
    if (action === 'list') return list(guests, current ? [current] : [], templates)
    if (action === 'operation' && current) {
      if (++polls === 2) {
        guests[0]!.state = current.action === 'save' ? 'saved' : 'running'
        current = { ...current, state: 'succeeded', message: 'Complete' }
      }
      return Response.json(current)
    }
    writes.push(body)
    if (action === 'create') {
      guests.push({ ...guest, template: body.template, state: 'running' })
      return Response.json({ ...op, action, state: 'succeeded', message: 'Ready' })
    }
    polls = 0
    guests[0]!.state = action === 'save' ? 'saving' : 'resuming'
    current = { ...op, action, id: (action === 'save' ? 'b' : 'c').repeat(32),
      message: action === 'save' ? 'Syncing guest' : 'Unpausing guest' }
    return Response.json(current)
  })
  await w.get('[data-testid=new-sandbox]').trigger('click')
  await w.get(picker).trigger('click')
  expect(w.findAll('#kube-template [role=radio]').map(item => item.attributes('value'))).toEqual(templates)
  await w.get('#kube-name').setValue('dev')
  await w.get('#kube-template [value=gemini]').trigger('click')
  expect(w.get('dialog[open]').text()).toContain('offline')
  await w.get('#kube-create-form').trigger('submit')
  await flushPromises()
  expect(w.get(card).text()).toContain('gemini')
  expect(w.get(card).text()).toContain('Terminal')
  await w.get('[aria-label="Filter by template"]').setValue('gemini')
  await w.get(card + ' [data-testid=kube-save]').trigger('click')
  expect(w.get('dialog[open]').text()).toContain('RAM stays allocated')
  expect(w.get('dialog[open]').text()).toContain('durable checkpoint')
  useConfirmState().answer(true)
  await flushPromises()
  expect(w.get(card).attributes('data-state')).toBe('saving')
  expect(w.get(card).text()).toContain('Syncing guest')
  expect(w.find('[data-testid=kube-stop]').exists()).toBe(false)
  await vi.advanceTimersByTimeAsync(2000)
  await flushPromises()
  expect(w.get(card).attributes('data-state')).toBe('saved')
  expect(w.get(card).text()).toContain('RAM stays allocated')
  expect(w.get('.targets').text()).toContain('1/2 allocated')
  expect(w.find('[data-testid=kube-stop]').exists()).toBe(false)
  await w.get('[aria-label="list view"]').trigger('click')
  await w.get('[aria-label="Filter by state"]').setValue('STATE_SAVED')
  expect(w.get('tbody tr').text()).toContain('gemini')
  await w.get('[aria-label="Filter by state"]').setValue('')
  await w.get('tbody [data-testid=kube-resume]').trigger('click')
  useConfirmState().answer(true)
  await flushPromises()
  expect(w.get('tbody tr').attributes('data-state')).toBe('resuming')
  expect(w.get('tbody tr').text()).toContain('Unpausing guest')
  expect(w.get('tbody tr').text()).not.toContain('Cold boot')
  await vi.advanceTimersByTimeAsync(2000)
  await flushPromises()
  expect(w.get('tbody tr').attributes('data-state')).toBe('running')
  expect(w.find('tbody [data-testid=kube-stop]').exists()).toBe(true)
  const requestId = expect.stringMatching(/^[a-f0-9]{32}$/)
  expect(writes).toEqual([
    { action: 'create', name: 'dev', template: 'gemini', requestId },
    { action: 'save', id: guest.id, requestId },
    { action: 'resume', id: guest.id, requestId },
  ])
})

it('uses reported compute availability in the picker and rechecks an open create form', async () => {
  resetMe(portal)
  let available = 0
  const writes: object[] = []
  const { w } = await render(async (url, init) => {
    if (url === kube) return Response.json({ clusters: [cluster] })
    const body = JSON.parse(String(init?.body))
    if (body.action === 'list') return Response.json({ ...upgraded, available, sandboxes: [] })
    writes.push(body)
    return Response.json({ ...op, action: 'create', state: 'succeeded' })
  })
  async function refresh(slots: number) {
    available = slots
    window.dispatchEvent(new Event('online'))
    await flushPromises()
  }
  expect(w.get('.targets').text()).toContain('0/3 allocated')
  await w.get('[data-testid=new-sandbox]').trigger('click')
  expect(w.get(picker).attributes('disabled')).toBeDefined()
  expect(w.get(picker).text()).toContain('0 compute slots available')
  await refresh(2)
  expect(w.get(picker).attributes('disabled')).toBeUndefined()
  await w.get(picker).trigger('click')
  const form = w.get('#kube-create-form')
  expect(form.text()).toContain('deny-all')
  expect(form.text()).toContain('offline')
  expect(form.text()).not.toContain('agent-https')
  expect(form.text()).toContain('system disk')
  await w.get('#kube-name').setValue('dev')
  await w.get('#kube-template [value=gemini]').trigger('click')
  expect(form.text()).toContain('agent-https')
  expect(form.text()).toContain('explicitly listed provider hosts')
  expect(form.text()).toContain('no provider credentials')
  expect(form.text()).toContain('vendor CLI')
  expect(form.text()).not.toContain('offline')
  await refresh(0)
  expect(w.get('[data-testid=kube-create]').attributes('disabled')).toBeDefined()
  await form.trigger('submit')
  expect(writes).toEqual([])
  await refresh(1)
  expect(form.text()).toContain('1 compute slot available')
  await form.trigger('submit')
  await flushPromises()
  expect(writes).toEqual([{ action: 'create', name: 'dev', template: 'gemini', requestId: expect.stringMatching(/^[a-f0-9]{32}$/) }])
})

it('filters mixed rows by effective policy and save mode and permits reuse at the allocation limit', async () => {
  resetMe(portal)
  const disk: ClusterSandbox = { ...guest, template: 'gemini', state: 'saved', policy: 'agent-https', saveMode: 'disk' }
  const base: ClusterSandbox = { ...guest, id: '2'.repeat(32), name: 'shell', template: 'base', policy: 'deny-all', saveMode: 'disk' }
  const ram: ClusterSandbox = { ...disk, id: '3'.repeat(32), name: 'old', policy: 'deny-all', saveMode: 'ram' }
  const { w } = await render(async url => url === kube ? Response.json({ clusters: [cluster] })
    : Response.json({ ...upgraded, sandboxes: [disk, base, ram] }))
  const row = (g: ClusterSandbox) => w.get('[data-sandbox-id="' + g.id + '"]')
  expect(w.get('.targets').text()).toContain('3/3 allocated')
  for (const layout of ['grid', 'list']) {
    await w.get('[aria-label="' + layout + ' view"]').trigger('click')
    expect(row(disk).text()).toContain('agent-https')
    expect(row(disk).text()).toContain('Compute released')
    expect(row(base).text()).toContain('deny-all')
    expect(row(base).text()).toContain('Disk save')
    expect(row(ram).text()).toContain('Legacy RAM')
    expect(row(ram).text()).toContain('RAM stays allocated')
    expect(row(ram).text()).not.toContain('agent-https')
    expect(row(base).get('[data-testid=kube-start]').attributes('disabled')).toBeUndefined()
    await row(disk).get('[data-testid=kube-resume]').trigger('click')
    expect(useConfirmState().pending.value?.message).toContain('disk checkpoint')
    useConfirmState().answer(false)
    const filter = w.get('[aria-label="Filter by policy"]')
    await filter.setValue('agent-https')
    expect(w.findAll('[data-testid=kube-sandbox]').map(r => r.attributes('data-sandbox-id'))).toEqual([disk.id])
    await filter.setValue('deny-all')
    expect(w.findAll('[data-testid=kube-sandbox]')).toHaveLength(2)
    await filter.setValue('')
    const search = w.get('.tools input[type=search]')
    await search.setValue('ram')
    expect(w.findAll('[data-testid=kube-sandbox]').map(r => r.attributes('data-sandbox-id'))).toEqual([ram.id])
    await search.setValue('')
  }
})

it('shows retained and Restore in grid and table and requires a separate Start after restoring', async () => {
  resetMe(portal)
  const retained: ClusterSandbox = { ...guest, name: 'p1-browser', state: 'retained' }
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === kube) return Response.json({ clusters: [cluster] })
    const { action } = JSON.parse(String(init?.body))
    if (action === 'restore') {
      retained.state = 'stopped'
      return Response.json({ ...op, action, state: 'succeeded', message: 'Workspace safe on disk' })
    }
    return list([retained])
  })
  const { w } = await render(fetch)
  const row = '[data-testid=kube-sandbox][data-cluster=workbench][data-sandbox-id="' + guest.id + '"]'
  const restore = row + ' [data-testid=kube-restore]'
  expect(w.get('article' + row).attributes('data-state')).toBe('retained')
  expect(w.get(restore).text()).toBe('Restore')
  expect(w.find('[data-testid=kube-start]').exists()).toBe(false)
  await w.get('[aria-label="list view"]').trigger('click')
  expect(w.get('tr' + row).text()).toContain('Encrypted /workspace retained')
  expect(w.get(restore).text()).toBe('Restore')
  await w.get(restore).trigger('click')
  expect(w.get('dialog[open]').text()).toContain('Start it separately')
  await w.get('dialog[open] .btn-primary').trigger('click')
  await flushPromises()
  expect(w.get(row).attributes('data-state')).toBe('stopped')
  expect(w.get(row + ' [data-testid=kube-start]').attributes('disabled')).toBeUndefined()
  expect(w.find(restore).exists()).toBe(false)
  expect(fetch.mock.calls.every(([url]) => url === kube || url === kube + '/workbench')).toBe(true)
  const writes = fetch.mock.calls.filter(([, init]) => String(init?.body).includes('requestId'))
  expect(writes.map(([, init]) => JSON.parse(String(init?.body)))).toEqual([
    { action: 'restore', id: guest.id, requestId: expect.stringMatching(/^[0-9a-f]{32}$/) },
  ])
})

it('disposes the previous operator before a pending confirmation can submit after role revocation', async () => {
  resetMe(portal)
  let role = 'operator'
  const fetch = vi.fn<typeof window.fetch>(async url => url === kube
    ? Response.json({ clusters: [{ ...cluster, role }] }) : list([guest]))
  const { w } = await render(fetch)
  await w.get(card + ' [data-testid=kube-start]').trigger('click')
  expect(useConfirmState().pending.value).not.toBeNull()
  role = 'viewer'
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  useConfirmState().answer(true)
  await flushPromises()
  expect(w.get(card).text()).toContain('Details')
  expect(w.find('[data-testid=kube-start], [data-testid=new-sandbox]').exists()).toBe(false)
  expect(fetch.mock.calls.every(([, init]) => !init?.body || init.body === '{"action":"list"}')).toBe(true)
})

it('keeps a pinned viewer on cluster tabs and aborts old history requests on guest changes', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  resetMe(portal)
  const stream = vi.fn()
  vi.stubGlobal('EventSource', stream)
  const other = { ...guest, name: 'other', id: '2'.repeat(32) }
  let delayed: ((value: Response) => void) | undefined
  let reads = 0
  let signal: AbortSignal | undefined
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === policyGet) return Response.json(emptyPolicy)
    if (url === kube) return Response.json({ clusters: [{ ...cluster, role: 'viewer' }] })
    const body = JSON.parse(String(init?.body))
    if (body.action === 'list') return list([guest, other])
    if (body.action !== 'events') throw new Error('unexpected write')
    if (body.id === guest.id && ++reads === 2) {
      signal = init?.signal ?? undefined
      return new Promise<Response>(resolve => { delayed = resolve })
    }
    return Response.json({ events: [{ kind: 'lifecycle', at: 101, message: body.id === guest.id ? 'First guest' : 'Second guest' }] })
  })
  const url = '/kubernetes?cluster=workbench&sandbox='
  const { w, router } = await render(fetch, url + guest.id + '&tab=logs')
  expect(w.get('#panel-logs').text()).toContain('First guest')
  expect(w.findAll('[role=tab]').map(t => t.text())).toEqual(['Overview', 'Logs', 'Activity', 'Network'])
  await vi.advanceTimersByTimeAsync(5000)
  expect(signal?.aborted).toBe(false)
  await router.push(url + other.id + '&tab=logs')
  await flushPromises()
  expect(signal?.aborted).toBe(true)
  delayed!(Response.json({ events: [{ kind: 'lifecycle', at: 102, message: 'Late response' }] }))
  await flushPromises()
  expect(w.get('#panel-logs').text()).toContain('Second guest')
  expect(w.text()).not.toContain('Late response')
  for (const tab of ['terminal', 'ports', 'settings', 'checkpoints']) {
    await router.push(url + other.id + '&tab=' + tab)
    await flushPromises()
    expect(w.get('#tab-overview').attributes('aria-selected')).toBe('true')
    expect(w.find('#kube-command, .actions button').exists()).toBe(false)
  }
  expect(stream).not.toHaveBeenCalled()
  expect(fetch.mock.calls.every(([url]) => url === kube || url === kube + '/workbench' || url === policyGet)).toBe(true)
})

// This case resets modules to load the app under an SSH router base. Keep it last.
it('opens the SSH picker link in the pinned document and submits only to that registration', async () => {
  vi.resetModules()
  history.replaceState(null, '', ssh + '?new=1')
  try {
    const { resetMe: signIn } = await import('../src/composables/useMe')
    signIn({ mode: 'local' })
    const { default: RemoteApp } = await import('../src/App.vue')
    const router = createRouter({ history: createMemoryHistory(ssh), routes: (await import('../src/router')).routes })
    await router.push('/?new=1')
    const path = '/api/v1/hosts/workbench/' + registration + '/creations'
    const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
      if (url === path && init?.method === 'POST') return Response.json({ message: 'Rejected' }, { status: 400 })
      if (url === path) return Response.json({ job: null })
      if (url === '/api/v1/blueprints') return Response.json([])
      if (url === '/api/v1/hosts') return Response.json({ hosts: [], profiles: [] })
      return Response.json({})
    })
    vi.stubGlobal('fetch', fetch)
    const w = mount(RemoteApp, { attachTo: document.body, global: { plugins: [router] } })
    await flushPromises()
    expect(w.get('dialog[open]').text()).toContain('Workspace path on workbench')
    await w.get('#ns-workspace').setValue('/work')
    await w.get('#new-sandbox').trigger('submit')
    await flushPromises()
    expect(fetch).toHaveBeenCalledWith(path, expect.objectContaining({ method: 'POST', body: JSON.stringify({
      template: 'claude', workspace: '/work',
    }) }))
    expect(fetch.mock.calls.some(([url]) => url === kube || url === '/api/v1/creations' || url === '/api/v1/fleet/sandboxes')).toBe(false)
  } finally {
    history.replaceState(null, '', '/')
  }
})
