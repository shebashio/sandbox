import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import App from '../src/App.vue'
import {
  commandError, kubernetes, validSandboxName, type Cluster, type ClusterSandbox, type Operation,
} from '../src/api/kubernetes'
import { resetSessionState } from '../src/api/session'
import { resetMe } from '../src/composables/useMe'
import { useConfirmState } from '../src/composables/useConfirm'
import { routes } from '../src/router'

const path = '/api/v1/kubernetes'
const operator: Cluster = { name: 'workbench', role: 'operator' }
const viewer: Cluster = { name: 'east', role: 'viewer' }
const sandbox: ClusterSandbox = { id: '1'.repeat(32), name: 'build', state: 'running', createdAt: 1730000000 }
const job: Operation = {
  id: 'a'.repeat(32), sandboxId: sandbox.id, state: 'running', action: 'create',
  message: 'Booting guest', createdAt: 1730000000,
}
const list = (sandboxes: ClusterSandbox[] = [sandbox], operations: Operation[] = []) => Response.json({
  capacity: 2, policy: 'deny-all', template: 'ubuntu-24.04', retention: 'workspace', sandboxes, operations,
})
const disk: ClusterSandbox = { ...sandbox, template: 'claude', policy: 'agent-https', saveMode: 'disk' }
const base: ClusterSandbox = { ...disk, id: '2'.repeat(32), name: 'shell', template: 'base', policy: 'deny-all' }
const ram: ClusterSandbox = { ...disk, id: '3'.repeat(32), name: 'legacy', policy: 'deny-all', saveMode: 'ram', state: 'saved' }
const upgraded = {
  capacity: 3, available: 1, policy: 'agent-https', saveMode: 'disk', template: 'ubuntu-24.04',
  templates: ['base', 'claude'], retention: 'workspace', sandboxes: [disk], operations: [],
}
const events = () => Response.json({ events: [{ at: 1730000000, kind: 'boot', message: 'VM ready' }] })
const test = (name: string) => `[data-testid="kube-${name}"]`

enableAutoUnmount(afterEach)
afterEach(() => {
  useConfirmState().answer(false)
  resetMe()
  resetSessionState()
  vi.useRealTimers()
  vi.unstubAllGlobals()
  history.replaceState(null, '', '/')
})

type Body = { action: string; id?: string; name?: string; requestId?: string; argv?: string[] }
async function page(
  respond: (body: Body, name: string) => Response | Promise<Response>,
  clusters = [operator], initial = '/kubernetes', hosted = false,
) {
  resetMe(hosted ? { mode: 'hosted', tenant: 't1' } : { mode: 'local' })
  const calls: Body[] = []
  const fetch = vi.fn<typeof window.fetch>(async (url, init) => {
    if (url === '/api/v1/creations') return Response.json({})
    if (url === '/api/v1/fleet/sandboxes') return Response.json({ hosts: [
      { name: 'local', error: null, generation: null, sandboxes: [] },
    ] })
    if (url === path) return Response.json({ clusters })
    if (clusters.some(c => url === '/api/v1/rpc/Policies/Get?cluster=' + c.name)) {
      const { sandbox } = JSON.parse(String(init?.body))
      return Response.json(sandbox === disk.id ? { name: disk.policy, builtin: true, rules: [
        { id: 'a'.repeat(32), resource: 'api.anthropic.com:443', origin: 'default', policy: disk.policy, decision: 'DECISION_ALLOW' },
        { id: 'b'.repeat(32), resource: 'api.anthropic.com', origin: 'added', sandboxId: disk.id, sandboxName: disk.name, decision: 'DECISION_DENY' },
      ] } : { name: 'deny-all', builtin: true, rules: [] })
    }
    const cluster = clusters.find(c => url === path + '/' + c.name)
    if (!cluster) throw new Error('Unexpected route: ' + String(url))
    const body = JSON.parse(String(init?.body)) as Body
    calls.push(body)
    return respond(body, cluster.name)
  })
  vi.stubGlobal('fetch', fetch)
  const router = createRouter({ history: createMemoryHistory(), routes })
  await router.push(initial)
  const w = mount(App, {
    attachTo: document.body,
    global: { plugins: [router], stubs: { TopBar: true, CommandPalette: true } },
  })
  await flushPromises()
  return { w, calls, fetch, router }
}

it('discovers clusters in Fleet and links to the correct controller endpoint', async () => {
  const { w, fetch, router, calls } = await page(b => b.action === 'list' ? list() : events(),
    [operator, viewer], '/inventory')
  expect(w.findAll('[data-testid=fleet-cluster]').map(a => a.attributes('href')))
    .toEqual(['/kubernetes?cluster=workbench', '/kubernetes?cluster=east'])
  expect(w.find('nav a[href="/kubernetes"], nav a[href="/inventory"]').exists()).toBe(false)
  expect(calls).toEqual([])
  await router.push('/kubernetes?cluster=east')
  await flushPromises()
  expect(calls).toEqual([{ action: 'list' }])
  expect(fetch).toHaveBeenCalledWith(path + '/east', expect.objectContaining({
    method: 'POST', headers: expect.objectContaining({ 'X-SBX-Request': '1' }), credentials: 'same-origin',
  }))
  await w.get('#tab-logs').trigger('click')
  await vi.dynamicImportSettled()
  await flushPromises()
  expect(w.get('#panel-logs').text()).toContain('VM ready')
  expect(w.find(test('new')).exists()).toBe(false)
  expect(router.currentRoute.value.fullPath).toBe('/sandboxes/' + sandbox.id + '/logs?cluster=east')
  await router.push('/kubernetes?cluster=east')
  await flushPromises()
  await w.get('#kube-cluster').setValue('workbench')
  await flushPromises()
  expect(w.find(test('new')).exists()).toBe(true)
})

it('hides disabled navigation, never substitutes another cluster, rejects unsafe names', async () => {
  const { w, calls } = await page(() => list(), [])
  expect(w.find('nav a[href="/kubernetes"]').exists()).toBe(false)
  expect(w.text()).toContain('No Kubernetes clusters')
  expect(calls).toEqual([])
  w.unmount()
  const bad = await page(() => list(), [operator], '/kubernetes?cluster=missing')
  expect(bad.calls).toEqual([])
  expect(bad.w.text()).toContain('Cluster unavailable')
  expect(() => kubernetes({ ...viewer, name: '../hosts' })).toThrow()
  for (const name of ['Foo', '1abc', 'a_b', '-abc', 'a'.repeat(33), 'abc\n']) expect(validSandboxName(name)).toBe(false)
})

it('keeps hosted viewers read-only even when operations and events are available', async () => {
  const { w, calls } = await page(b => b.action === 'list' ? list([sandbox], [job]) : events(),
    [viewer], '/kubernetes', true)
  expect(w.find('nav a[href="/kubernetes"], nav a[href="/inventory"]').exists()).toBe(false)
  expect(w.text()).toContain('Viewer')
  expect(w.get(test('operations')).text()).toContain('Booting guest')
  await w.get('#tab-logs').trigger('click')
  await vi.dynamicImportSettled()
  await flushPromises()
  expect(w.get('#panel-logs').text()).toContain('VM ready')
  for (const action of ['new', 'exec', 'terminal', 'save', 'resume', 'start', 'stop', 'remove', 'restore']) expect(w.find(test(action)).exists()).toBe(false)
  const api = kubernetes(viewer)
  const { signal } = new AbortController()
  await expect(api.exec(sandbox.id, 'ls', signal)).rejects.toThrow('Operator')
  expect(() => api.terminal(sandbox.id)).toThrow('Operator')
  expect(() => kubernetes(operator).terminal(sandbox.id + '?mode=attach')).toThrow('Invalid sandbox ID')
  await expect(api.change({ action: 'stop', id: sandbox.id }, job.id, signal)).rejects.toThrow('Operator')
  expect(calls.map(c => c.action)).toEqual(['list', 'list', 'events'])
})

it('validates create, retries an ambiguous write with the same ID and tracks it to completion', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  let writes = 0
  let polls = 0
  const { w, calls } = await page(body => {
    switch (body.action) {
      case 'list': return writes < 2 ? list([]) : polls < 2 ? list([{ ...sandbox, state: 'creating' }], [job])
        : list([sandbox], [{ ...job, state: 'succeeded', message: 'Created' }])
      case 'create':
        if (++writes === 1) throw new Error('dropped')
        return Response.json(job)
      case 'operation': return Response.json(++polls === 1 ? job : { ...job, state: 'succeeded', message: 'Created' })
      default: return events()
    }
  })
  await w.get(test('new')).trigger('click')
  expect(w.find('#kube-template').exists()).toBe(false)
  await w.get('#kube-name').setValue('Bad name')
  await w.get('#kube-create-form').trigger('submit')
  expect(writes).toBe(0)
  await w.get('#kube-name').setValue('build')
  await w.get('#kube-create-form').trigger('submit')
  await flushPromises()
  expect(writes).toBe(1)
  await w.get(test('retry')).trigger('click')
  await flushPromises()
  const submissions = calls.filter(b => b.action === 'create')
  expect(submissions[0]).toEqual({ action: 'create', name: 'build', requestId: expect.stringMatching(/^[a-f0-9]{32}$/) })
  expect(submissions[1]).toEqual(submissions[0])
  expect(w.get(test('operations')).text()).toContain('Booting guest')
  await vi.advanceTimersByTimeAsync(2000)
  await flushPromises()
  expect(calls.filter(b => b.action === 'operation')).toEqual(Array(2).fill({ action: 'operation', id: job.id }))
  expect(w.get(test('operations')).text()).toContain('Created')
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  expect(w.find(test('exec')).exists()).toBe(true)
})

it('recovers from a disconnected poll after reload, without resubmitting a change', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  let polls = 0
  const { w, calls } = await page(b => {
    if (b.action === 'list') return list([sandbox], polls === 2 ? [] : [job])
    if (b.action === 'operation') {
      if (++polls === 1) return Response.json({ message: 'Temporarily unavailable' }, { status: 503 })
      return Response.json({ ...job, state: 'failed', message: 'Boot failed' })
    }
    return events()
  })
  await vi.advanceTimersByTimeAsync(2000)
  await flushPromises()
  expect(w.text()).toContain('Reconnecting')
  expect(w.get(test('stop')).attributes('disabled')).toBeDefined()
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  expect(w.text()).not.toContain('Reconnecting')
  expect(w.get(test('operations')).text()).toContain('Boot failed')
  expect(calls.every(c => ['list', 'operation', 'events'].includes(c.action))).toBe(true)
})

it('confirms cold stops and retention, restores stopped and sends only valid transitions', async () => {
  let state: ClusterSandbox['state'] = 'running'
  const { w, calls } = await page(b => {
    if (b.action === 'list') return list([{ ...sandbox, state }])
    if (b.action === 'events') return events()
    state = b.action === 'stop' || b.action === 'restore' ? 'stopped' : b.action === 'remove' ? 'retained' : 'running'
    return Response.json({ ...job, action: b.action, state: 'succeeded' })
  })
  const dialog = useConfirmState()
  await w.get(test('stop')).trigger('click')
  expect(dialog.pending.value?.message).toContain('outside /workspace')
  dialog.answer(false)
  await flushPromises()
  expect(calls.filter(c => c.action === 'stop')).toHaveLength(0)
  for (const action of ['stop', 'remove', 'restore', 'start']) {
    await w.get(test(action)).trigger('click')
    expect(dialog.pending.value?.message).toContain('/workspace')
    if (action === 'remove') expect(dialog.pending.value?.message).toContain('retain')
    if (action === 'restore') expect(dialog.pending.value?.message).toContain('stopped')
    dialog.answer(true)
    await flushPromises()
    expect(calls.find(c => c.action === action)).toEqual({ action, id: sandbox.id, requestId: expect.stringMatching(/^[0-9a-f]{32}$/) })
  }
  expect(new Set(calls.filter(c => c.requestId).map(c => c.requestId)).size).toBe(4)
})

it('sends one shell argument, escapes event and exec output, and clears it on selection change', async () => {
  const other = { ...sandbox, id: '2'.repeat(32), name: 'worker' }
  const { w, calls, router } = await page(b => {
    if (b.action === 'list') return list([sandbox, other])
    if (b.action === 'events') return Response.json({ events: [{ at: 20, kind: 'run', message: '<img src=x>' }] })
    return Response.json({ exitCode: 17, output: '<script>bad()</script>\n' })
  })
  expect(w.get(test('new')).attributes('disabled')).toBeDefined()
  expect(commandError('💡'.repeat(2100))).toContain('8 KiB')
  const command = "printf 'a b'\nexit 17"
  await w.get('#tab-logs').trigger('click')
  await vi.dynamicImportSettled()
  await flushPromises()
  expect(w.get('#panel-logs').text()).toContain('<img src=x>')
  expect(w.find('#panel-logs img').exists()).toBe(false)
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  await w.get('#kube-command').setValue(command)
  await w.get(test('exec')).trigger('click')
  await flushPromises()
  expect(calls.filter(c => c.action === 'exec')).toEqual([{ action: 'exec', id: sandbox.id, argv: ['sh', '-lc', command] }])
  expect(w.text()).toContain('Exit code 17')
  expect(w.get(test('output')).text()).toContain('<script>')
  expect(w.find('.kubernetes img,.kubernetes script').exists()).toBe(false)
  await router.push('/sandboxes/' + other.id + '/terminal?cluster=workbench')
  await flushPromises()
  expect(w.find(test('output')).exists()).toBe(false)
  expect((w.get('#kube-command').element as HTMLTextAreaElement).value).toBe('')
})

it('cancels a late command response on cluster switch even if both clusters use the same sandbox ID', async () => {
  let finish!: (response: Response) => void
  const { w, fetch, router } = await page(b => {
    if (b.action === 'exec') return new Promise<Response>(resolve => { finish = resolve })
    return b.action === 'list' ? list() : events()
  }, [operator, viewer])
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  await w.get('#kube-command').setValue('ls')
  await w.get(test('exec')).trigger('click')
  const execution = fetch.mock.calls.find(([, init]) => String(init?.body).includes('"action":"exec"'))
  expect(execution?.[1]?.signal?.aborted).toBe(false)
  await router.push('/kubernetes?cluster=east')
  await flushPromises()
  expect(execution?.[1]?.signal?.aborted).toBe(true)
  finish(Response.json({ exitCode: 0, output: 'private command response' }))
  await flushPromises()
  expect(w.text()).not.toContain('private command response')
  expect(w.find('#kube-command').exists()).toBe(false)
})

it('pins the selected cluster across reordered discovery and removes controls after role revocation', async () => {
  const clusters = [operator, viewer]
  const { w, calls } = await page(b => b.action === 'list' ? list([{ ...sandbox, state: 'failed' }]) : events(), clusters)
  expect(w.get(test('stop')).text()).toBe('Stop')
  expect(w.find(test('remove')).exists()).toBe(false)
  clusters.reverse()
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  expect((w.get('#kube-cluster').element as HTMLSelectElement).value).toBe(operator.name)
  clusters[1] = { ...operator, role: 'viewer' }
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  expect(w.find(test('stop')).exists()).toBe(false)
  expect(w.find(test('new')).exists()).toBe(false)
  expect(w.text()).toContain('Viewer')
  expect(calls.every(c => ['events', 'list'].includes(c.action))).toBe(true)
  clusters.pop()
  window.dispatchEvent(new Event('online'))
  await flushPromises()
  expect(w.text()).toContain('Cluster unavailable')
  expect(w.find(test('sandbox')).exists()).toBe(false)
})

it('validates optional template metadata and rejects unknown create templates before posting', async () => {
  const api = kubernetes(operator)
  const { signal } = new AbortController()
  const fetch = vi.fn<typeof window.fetch>()
  vi.stubGlobal('fetch', fetch)
  const legacy = await list([{ ...sandbox, template: 'ubuntu-24.04' }]).json()
  fetch.mockResolvedValueOnce(Response.json(legacy))
  expect(await api.list(signal)).toEqual(legacy)
  for (const invalid of [
    { templates: ['base', 'claude', 'codex', 'other'] },
    { templates: ['base', 'claude', 'codex', 'codex'] },
    { templates: ['claude'] }, { templates: null }, { sandboxes: [{ ...sandbox, template: 'other' }] },
  ]) {
    fetch.mockResolvedValueOnce(Response.json({ ...legacy, ...invalid }))
    await expect(api.list(signal)).rejects.toThrow('Invalid Kubernetes sandbox inventory')
  }
  fetch.mockClear()
  await expect(api.change({ action: 'create', name: 'dev', template: 'unknown' as 'base' }, job.id, signal))
    .rejects.toThrow('Invalid sandbox request')
  expect(fetch).not.toHaveBeenCalled()
})

it('checks both inventory schemas and rejects mixed, incomplete or unsafe capabilities', async () => {
  const api = kubernetes(operator)
  const { signal } = new AbortController()
  const fetch = vi.fn<typeof window.fetch>()
  vi.stubGlobal('fetch', fetch)
  const legacy = await list().json()
  for (const valid of [
    legacy, upgraded, { ...upgraded, sandboxes: [], available: 2 },
    { ...upgraded, sandboxes: [disk, base, ram], available: 0 },
    { ...upgraded, sandboxes: [{ ...disk, policy: 'deny-all' }] },
  ]) {
    fetch.mockResolvedValueOnce(Response.json(valid))
    await expect(api.list(signal)).resolves.toEqual(valid)
  }
  for (const invalid of [
    { ...legacy, available: 0 }, { ...legacy, saveMode: 'disk' }, { ...legacy, sandboxes: [disk] },
    ...[undefined, null, '1', 0.5, -1, 3].map(available => ({ ...upgraded, available })),
    { ...upgraded, sandboxes: [disk, base], available: 2 },
    { ...upgraded, sandboxes: [disk, base, ram] },
    { ...upgraded, capacity: 4 }, { ...upgraded, policy: 'deny-all' }, { ...upgraded, retention: 'system' },
    ...[undefined, null, 'ram'].map(saveMode => ({ ...upgraded, saveMode })),
    ...[
      sandbox, { ...disk, policy: undefined }, { ...disk, policy: 'allow-all' },
      { ...disk, saveMode: undefined }, { ...disk, saveMode: 'ram' }, { ...base, saveMode: 'other' },
      ...['base', 'ubuntu-24.04', undefined].map(template => ({ ...disk, template })),
    ].map(row => ({ ...upgraded, sandboxes: [row] })),
  ]) {
    fetch.mockResolvedValueOnce(Response.json(invalid))
    await expect(api.list(signal)).rejects.toThrow('Invalid Kubernetes sandbox inventory')
  }
})

it('explains effective networking and upgrades for each guest and shows allowed network events', async () => {
  const messages = ['Allowed DNS lookup', 'Allowed connection to port 443']
  const { w, router } = await page(b => b.action === 'list'
    ? Response.json({ ...upgraded, available: 0, sandboxes: [disk, base, ram] })
    : Response.json({ events: messages.map(message => ({ kind: 'network', message, at: 123 })) }))
  expect(w.get(test('new')).attributes('disabled')).toBeDefined()
  expect(w.text()).toContain('3/3 allocated')
  const detail = () => w.get('section.detail')
  expect(detail().text()).toContain('agent-https')
  expect(detail().text()).toContain('Effective egress policy')
  expect(detail().text().replace(/\s+/g, ' ')).toContain('0 allow · 1 deny · 1 override')
  expect(detail().findAll('.rules li')).toHaveLength(1)
  expect(detail().get('.rules li').text()).toContain('deny')
  expect(detail().get('.policy-head a').attributes('href')).toBe('/sandboxes/' + disk.id + '/network?cluster=workbench#network-rules')
  expect(detail().text()).toContain('individual hosts in Network')
  expect(detail().text()).toContain('HTTPS')
  expect(detail().text()).toContain('CLI')
  expect(detail().text()).not.toContain('offline')
  await w.get('#tab-logs').trigger('click')
  await vi.dynamicImportSettled()
  await flushPromises()
  for (const message of messages) expect(w.get('#panel-logs').text()).toContain(message)
  await w.get('#tab-overview').trigger('click')
  await flushPromises()
  await router.push('/kubernetes')
  await flushPromises()
  await w.get('[data-sandbox-id="' + base.id + '"]').trigger('click')
  await flushPromises()
  expect(detail().text()).toContain('offline')
  expect(detail().text()).toContain('deny-all')
  expect(detail().find(test('agent')).exists()).toBe(false)
  expect(detail().text()).not.toContain('agent-https')
  await router.push('/kubernetes')
  await flushPromises()
  await w.get('[data-sandbox-id="' + ram.id + '"]').trigger('click')
  await flushPromises()
  expect(detail().text()).toContain('Agents are offline')
  expect(detail().text()).toContain('Stop and Start')
  expect(detail().text()).toContain('RAM stays allocated')
  await w.get(test('resume')).trigger('click')
  expect(useConfirmState().pending.value?.message).toContain('stays offline')
})

it('distinguishes disk checkpoints from cold starts and rechecks the mode before confirmation', async () => {
  let guest = { ...disk }
  let operations: Operation[] = []
  const { w, calls } = await page(b => {
    if (b.action === 'list') return Response.json({ ...upgraded, sandboxes: [guest], operations })
    if (b.action === 'operation') return Response.json({ ...job, action: 'save', state: 'succeeded' })
    return events()
  })
  async function refresh() {
    await w.get(test('refresh')).trigger('click')
    await flushPromises()
  }
  const dialog = useConfirmState()
  await w.get(test('stop')).trigger('click')
  expect(dialog.pending.value?.message).toContain('system disk')
  expect(dialog.pending.value?.message).not.toContain('discards')
  guest = { ...guest, saveMode: 'ram', policy: 'deny-all' }
  await refresh()
  dialog.answer(true)
  await flushPromises()
  expect(calls.some(b => b.action === 'stop')).toBe(false)
  await w.get(test('stop')).trigger('click')
  expect(dialog.pending.value?.message).toContain('outside /workspace')
  expect(dialog.pending.value?.message).toContain('upgrade')
  dialog.answer(false)
  guest = { ...disk, state: 'stopped' }
  await refresh()
  await w.get(test('start')).trigger('click')
  expect(dialog.pending.value?.message).toContain('existing encrypted system disk')
  dialog.answer(false)
  guest.state = 'saving'
  operations = [{ ...job, action: 'save', message: 'Writing checkpoint' }]
  await refresh()
  expect(w.get(test('progress')).text()).toContain('Saving to disk · Writing checkpoint')
  guest.state = 'saved'
  operations = [{ ...job, id: 'b'.repeat(32), createdAt: job.createdAt + 1, action: 'resume', state: 'failed', message: 'No free slot' }]
  await refresh()
  expect(w.get(test('progress')).text()).toContain('No free slot')
  expect(w.get(test('progress')).text()).toContain('Compute released')
  await w.get(test('resume')).trigger('click')
  expect(dialog.pending.value?.message).toContain('disk checkpoint')
  dialog.answer(false)
  guest.state = 'resuming'
  operations = [{ ...job, id: 'c'.repeat(32), action: 'start', message: 'Loading checkpoint' }]
  await refresh()
  expect(w.get(test('progress')).text()).toContain('Resuming from disk · Loading checkpoint')
  expect(w.get(test('progress')).text()).not.toContain('RAM')
})

it('shows detail progress for a start that resumes a saved VM and keeps failed saves actionable', async () => {
  const guest: ClusterSandbox = { ...sandbox, template: 'claude', state: 'saved' }
  let operation: Operation | undefined
  const { w, calls } = await page(b => {
    if (b.action === 'list') return list([guest], operation ? [operation] : [])
    if (b.action === 'events') return events()
    if (b.action === 'operation') return Response.json(operation)
    if (b.action === 'resume') {
      guest.state = 'resuming'
      operation = { ...job, action: 'resume', message: 'Continuing processes' }
      return Response.json(operation)
    }
    return Response.json({ message: 'Disconnect other terminals first' }, { status: 409 })
  })
  expect(w.get(test('progress')).text()).toContain('RAM stays allocated')
  expect(w.find(test('stop')).exists()).toBe(false)
  expect(w.find(test('terminal')).exists()).toBe(false)
  await w.get(test('resume')).trigger('click')
  useConfirmState().answer(true)
  await flushPromises()
  expect(w.get(test('progress')).text()).toContain('Continuing processes')
  expect(w.find(test('stop')).exists()).toBe(false)
  guest.state = 'running'
  operation = { ...job, action: 'resume', state: 'succeeded', message: 'Resumed' }
  await w.get(test('refresh')).trigger('click')
  await flushPromises()
  expect(w.get(test('progress')).text()).toContain('Resumed')
  await w.get(test('save')).trigger('click')
  useConfirmState().answer(true)
  await flushPromises()
  expect(w.text()).toContain('Disconnect other terminals first')
  expect(w.get(test('save')).attributes('disabled')).toBeUndefined()
  expect(calls.filter(c => c.requestId).map(c => c.action)).toEqual(['resume', 'save'])
  guest.state = 'resuming'
  operation = { ...job, id: 'b'.repeat(32), action: 'start', message: 'Unpausing' }
  await w.get(test('refresh')).trigger('click')
  await flushPromises()
  expect(w.get(test('progress')).text()).toContain('Resuming from RAM')
  expect(w.get(test('progress')).text()).not.toContain('Cold boot')
})

it('offers only Resume for a disk guest with an interrupted restore', async () => {
  const stoppedRestore = { ...job, action: 'resume', state: 'failed', message: 'Retry Resume to verify the original checkpoint.' }
  const { w } = await page(b => b.action === 'list'
    ? Response.json({ ...upgraded, sandboxes: [{ ...disk, state: 'failed' }], operations: [stoppedRestore] })
    : events())
  expect(w.find(test('stop')).exists()).toBe(false)
  expect(w.find(test('resume')).exists()).toBe(true)
  expect(w.find(test('terminal')).exists()).toBe(false)
})

it('does not discover clusters or use controller endpoints from SSH documents', async () => {
  history.replaceState(null, '', '/fleet/lab/' + 'd'.repeat(32) + '/kubernetes')
  vi.resetModules()
  const fetch = vi.fn()
  vi.stubGlobal('fetch', fetch)
  const target = await import('../src/api/target')
  expect(target.unavailable('/kubernetes')).toBe(true)
  const api = await import('../src/api/kubernetes')
  await expect(api.discoverClusters(new AbortController().signal)).rejects.toThrow('controller')
  expect(() => api.kubernetes(operator)).toThrow('controller')
  expect(fetch).not.toHaveBeenCalled()
})
