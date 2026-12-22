import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import KubernetesWorkspace from '../src/components/KubernetesWorkspace.vue'
import TerminalTab from '../src/views/sandbox/TerminalTab.vue'
import { useConfirmState } from '../src/composables/useConfirm'

const id = '1'.repeat(32)
const other = '2'.repeat(32)
const start = '[data-testid=kube-terminal]'
const save = '[data-testid=kube-save]'
const focus = vi.fn()
const fit = vi.fn()
const dispose = vi.fn()
const write = vi.fn()
let input: (text: string) => void
let binary: (text: string) => void
let resize: (size: { cols: number; rows: number }) => void
let refit: () => void
let socket: Socket

class Socket {
  static OPEN = 1
  readyState = Socket.OPEN
  send = vi.fn<(frame: string) => void>()
  close = vi.fn()
  onmessage?: (event: { data: unknown }) => void
  constructor(readonly url: string) { socket = this }
  receive(frame: object) { this.onmessage?.({ data: JSON.stringify(frame) }) }
  sent() { return this.send.mock.calls.map(([text]) => JSON.parse(text)) }
}

vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit = fit } }))
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 80
    rows = 24
    options = { disableStdin: true }
    open = vi.fn()
    focus = focus
    input(text: string) { input(text) }
    loadAddon = vi.fn()
    dispose = vi.fn()
    write = write
    onData(fn: typeof input) { input = fn; return { dispose } }
    onBinary(fn: typeof binary) { binary = fn; return { dispose } }
    onResize(fn: typeof resize) { resize = fn; return { dispose } }
  },
}))

enableAutoUnmount(afterEach)
afterEach(() => {
  useConfirmState().answer(false)
  vi.unstubAllGlobals()
  vi.clearAllMocks()
})

beforeEach(() => {
  vi.stubGlobal('WebSocket', Socket)
  vi.stubGlobal('ResizeObserver', class {
    constructor(fn: typeof refit) { refit = fn }
    observe = vi.fn()
    disconnect = vi.fn()
  })
  vi.stubGlobal('fetch', vi.fn())
})

const policyEndpoint = '/api/v1/rpc/Policies/Get?cluster=west'
async function workspace(options: { onDiskSave?: () => void; legacy?: boolean; role?: 'operator' | 'viewer' } = {}) {
  vi.mocked(fetch).mockImplementation(async (url, init) => {
    if (url === policyEndpoint) return Response.json({ name: 'deny-all', builtin: true, rules: [] })
    const { action } = JSON.parse(String(init?.body))
    if (action === 'events') return Response.json({ events: [] })
    if (options.onDiskSave) {
      if (action === 'save') {
        options.onDiskSave()
        return Response.json({ id: 'a'.repeat(32), sandboxId: id, action, state: 'succeeded', message: 'Saved', createdAt: 110 })
      }
      return Response.json({
        capacity: 3, available: 1, template: 'ubuntu-24.04', templates: ['base', 'codex'],
        policy: 'agent-https', saveMode: 'disk', retention: 'workspace', operations: [],
        sandboxes: [{ id, name: 'dev', state: 'running', template: 'codex', createdAt: 100, saveMode: 'disk', policy: 'agent-https' }],
      })
    }
    return Response.json({
      capacity: 2, template: 'ubuntu-24.04', templates: options.legacy ? undefined : ['base', 'codex'], policy: 'deny-all',
      retention: 'workspace', operations: [], sandboxes: [
        { id, name: 'dev', state: 'running', template: options.legacy ? undefined : 'codex', createdAt: 100 },
        { id: other, name: 'other', state: 'running', template: 'base', createdAt: 101 },
      ],
    })
  })
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: {} },
      { path: '/sandboxes/:name/:tab?', name: 'sandbox', component: KubernetesWorkspace },
    ],
  })
  await router.push('/sandboxes/' + id + '/terminal?cluster=west')
  const w = mount(KubernetesWorkspace, {
    attachTo: document.body,
    props: { cluster: { name: 'west', role: options.role ?? 'operator' }, unverified: false }, global: { plugins: [router] },
  })
  await flushPromises()
  return w
}

async function detail(button = start, onDiskSave?: () => void) {
  const w = await workspace({ onDiskSave })
  await w.get(button).trigger('click')
  await vi.dynamicImportSettled()
  await flushPromises()
  return w
}

it('launches only the selected agent after an explicit click and PTY readiness', async () => {
  await detail('[data-testid=kube-agent]')
  expect(socket.sent()).toEqual([])
  socket.receive({ ready: true })
  expect(socket.sent()).toEqual([{ cols: 80, rows: 24 }, { data: btoa('exec codex\r') }])
})

it('keeps the terminal on cancellation and closes it before submitting a confirmed disk save', async () => {
  const submit = vi.fn()
  const w = await detail(start, submit)
  socket.receive({ ready: true })
  expect(w.get(save).attributes('disabled')).toBeUndefined()
  expect(w.get('[data-testid=kube-stop]').attributes('disabled')).toBeDefined()
  await w.get(save).trigger('click')
  const dialog = useConfirmState()
  expect(dialog.pending.value?.message).toContain('closes terminals first')
  expect(dialog.pending.value?.message).toContain('releases compute')
  dialog.answer(false)
  await flushPromises()
  expect(socket.close).not.toHaveBeenCalled()
  expect(submit).not.toHaveBeenCalled()
  await w.get(save).trigger('click')
  dialog.answer(true)
  await flushPromises()
  expect(submit).toHaveBeenCalledOnce()
  expect(socket.close).toHaveBeenCalledOnce()
  expect(socket.close).toHaveBeenCalledBefore(submit)
  expect(w.find('[data-testid=kube-disconnect]').exists()).toBe(false)
})

it('fits a same-origin PTY, waits for ready, preserves raw bytes, and releases the attachment on exit', async () => {
  const w = await detail()
  expect(socket.url).toBe('ws://' + location.host + '/api/v1/kubernetes/west/terminal/' + id)
  expect(w.get(save).attributes('disabled')).toBeDefined()
  expect(fit).toHaveBeenCalledOnce()
  refit()
  expect(fit).toHaveBeenCalledTimes(2)
  input('early')
  resize({ cols: 50, rows: 30 })
  expect(socket.sent()).toEqual([])
  socket.receive({ ready: true })
  resize({ cols: 501, rows: 1 })
  expect(socket.sent()).toEqual([{ cols: 80, rows: 24 }, { cols: 500, rows: 2 }])
  const paste = 'a'.repeat(4095) + '💡'
  input(paste)
  binary('\x00\xff')
  const chunks = socket.sent().slice(2).map(m => atob(m.data))
  expect(chunks.map(c => c.length)).toEqual([4096, 3, 2])
  expect(chunks.join('')).toBe('a'.repeat(4095) + '\xf0\x9f\x92\xa1\x00\xff')
  socket.receive({ data: btoa('\x00\xff\xf0') })
  expect(write).toHaveBeenCalledWith(Uint8Array.of(0, 255, 240))
  expect(w.get('#kube-command').attributes('disabled')).toBeDefined()
  expect(w.get(start).attributes('disabled')).toBeDefined()
  expect(w.get(save).attributes('disabled')).toBeDefined()
  socket.receive({ exit: 17 })
  await flushPromises()
  expect(w.text()).toContain('Shell exited with code 17')
  expect(w.get(save).attributes('disabled')).toBeUndefined()
  expect(dispose).toHaveBeenCalledTimes(3)
  expect(socket.close).toHaveBeenCalledOnce()
})

it('disconnects on demand and releases a reconnected shell when selection changes', async () => {
  const w = await detail()
  socket.receive({ ready: true })
  await w.get('[data-testid=kube-disconnect]').trigger('click')
  expect(socket.close).toHaveBeenCalledOnce()
  expect(w.get(save).attributes('disabled')).toBeUndefined()
  await w.get(start).trigger('click')
  await vi.dynamicImportSettled()
  expect(socket.close).not.toHaveBeenCalled()
  await w.get('[data-sandbox-id="' + other + '"]').trigger('click')
  expect(w.find('[data-testid=kube-agent]').exists()).toBe(false)
  expect(socket.close).toHaveBeenCalledOnce()
  expect(w.text()).not.toContain('Connected')
  expect(w.get(save).attributes('disabled')).toBeUndefined()
})

it('renders server errors as text even before ready', async () => {
  const w = await detail()
  socket.receive({ error: '<img src=x>' })
  await flushPromises()
  expect(w.get('[role=alert]').text()).toBe('<img src=x>')
  expect(w.find('img').exists()).toBe(false)
  expect(socket.close).toHaveBeenCalledOnce()
})

it.each([
  ['oversize', JSON.stringify({ data: btoa('x'.repeat(4097)) })],
  ['invalid base64', '{"data":"*"}'],
  ['mixed', '{"exit":0,"data":"AA=="}'],
  ['binary', new Uint8Array([0])],
  ['duplicate ready', '{"ready":true}'],
])('rejects %s terminal frames', async (_, data) => {
  const w = await detail()
  socket.receive({ ready: true })
  socket.onmessage?.({ data })
  await flushPromises()
  expect(write).not.toHaveBeenCalled()
  expect(socket.close).toHaveBeenCalledOnce()
  expect(w.text()).toContain('Invalid terminal response')
})

it('keeps local auto-start, PID, resize, SIGINT, shell switching and signal exits', async () => {
  const w = mount(TerminalTab, {
    props: { active: true, sandbox: { id: 'local-id', name: 'dev', template: 'codex', state: 'STATE_STOPPED' } },
  })
  expect(w.text()).toContain('connecting starts it first')
  expect(w.find('#kube-command').exists()).toBe(false)
  const button = (label: string) => w.findAll('button').find(b => b.text() === label)!
  await button('Attach agent').trigger('click')
  await vi.dynamicImportSettled()
  expect(socket.url).toBe('ws://' + location.host + '/api/v1/terminal/local-id?mode=attach&cols=80&rows=24')
  socket.receive({ type: 'started', pid: 123 })
  await flushPromises()
  expect(w.text()).toContain('Agent · pid 123')
  await button('Interrupt').trigger('click')
  expect(socket.sent()).toEqual([{ type: 'resize', cols: 80, rows: 24 }, { type: 'signal', signal: 2 }])
  const first = socket
  await button('Shell').trigger('click')
  await vi.dynamicImportSettled()
  expect(first.close).toHaveBeenCalledOnce()
  expect(socket.url).toContain('mode=shell')
  socket.receive({ type: 'started', pid: 456 })
  first.receive({ type: 'exit', code: 0 })
  await flushPromises()
  expect(w.text()).toContain('Shell · pid 456')
  socket.receive({ type: 'exit', signal: 15 })
  await flushPromises()
  expect(w.text()).toContain('Shell ended by SIGTERM')
  expect(fetch).not.toHaveBeenCalled()
})

it('keeps the PTY across detail tabs, sends Ctrl-C as input, and disconnects on lost access', async () => {
  const w = await detail()
  const original = socket
  const closeStream = vi.fn()
  vi.stubGlobal('EventSource', class extends EventTarget { close = closeStream })
  await w.get('#tab-network').trigger('click')
  await flushPromises()
  expect(w.get('#panel-terminal').isVisible()).toBe(false)
  socket.receive({ ready: true })
  expect(focus).not.toHaveBeenCalled()
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  expect(closeStream).toHaveBeenCalledOnce()
  expect(socket).toBe(original)
  expect(socket.close).not.toHaveBeenCalled()
  expect(focus).toHaveBeenCalledOnce()
  expect(w.get('#panel-terminal').text()).not.toContain('pid')
  await w.get('button[title="Send Ctrl-C"]').trigger('click')
  expect(socket.sent().at(-1)).toEqual({ data: btoa('\x03') })
  await w.setProps({ unverified: true })
  expect(socket.close).toHaveBeenCalledOnce()
  expect(w.get(start).attributes('disabled')).toBeDefined()
  expect(w.get('#kube-command').attributes('disabled')).toBeDefined()
  expect(vi.mocked(fetch).mock.calls.every(([url]) => url === '/api/v1/kubernetes/west' || url === policyEndpoint)).toBe(true)
})

it('blocks concurrent commands and attachment, then refreshes logs on demand and preserves output across tabs', async () => {
  const w = await workspace()
  let respond!: (value: Response) => void
  vi.mocked(fetch).mockImplementationOnce(() => new Promise(resolve => { respond = resolve }))
  await w.get('#kube-command').setValue("printf 'a b'")
  await w.get('[data-testid=kube-exec]').trigger('click')
  expect(w.get(start).attributes('disabled')).toBeDefined()
  expect(w.get('[data-testid=kube-stop]').attributes('disabled')).toBeDefined()
  await w.get('#panel-terminal form').trigger('submit')
  await w.get('#tab-overview').trigger('click')
  await flushPromises()
  respond(Response.json({ exitCode: 17, output: '<img src=x>' }))
  await flushPromises()
  await w.get('#tab-terminal').trigger('click')
  await flushPromises()
  await w.get('#tab-logs').trigger('click')
  await flushPromises()
  const requests = vi.mocked(fetch).mock.calls.map(([, init]) => JSON.parse(String(init?.body)))
  expect(requests.filter(r => r.action === 'exec')).toEqual([{ action: 'exec', id, argv: ['sh', '-lc', "printf 'a b'"] }])
  expect(requests.at(-1)).toEqual({ action: 'events', id })
  expect(w.get('[data-testid=kube-output]').text()).toBe('<img src=x>')
  expect(w.find('#panel-terminal img').exists()).toBe(false)
  expect(w.get(start).attributes('disabled')).toBeUndefined()
})

it('supports command-only clusters, validates input and reauthorizes without retrying', async () => {
  const w = await workspace({ legacy: true })
  expect(w.find(start).exists()).toBe(false)
  expect(w.find('[data-testid=kube-agent]').exists()).toBe(false)
  await w.get('#kube-command').setValue('💡'.repeat(2100))
  expect(w.get('[data-testid=kube-exec]').attributes('disabled')).toBeDefined()
  await w.get('#kube-command').setValue('pwd')
  vi.mocked(fetch).mockResolvedValueOnce(Response.json({ message: 'Access denied' }, { status: 403 }))
  await w.get('[data-testid=kube-exec]').trigger('click')
  await flushPromises()
  expect(w.text()).toContain('Access denied')
  expect(w.emitted('reauthorize')).toHaveLength(1)
  expect(vi.mocked(fetch).mock.calls.filter(([, init]) => JSON.parse(String(init?.body)).action === 'exec')).toHaveLength(1)
})

it('hides both terminal modes for viewers and never falls back to a local terminal', async () => {
  const w = await workspace({ role: 'viewer' })
  expect(w.find('#tab-terminal, .xterm-host, #kube-command').exists()).toBe(false)
  expect(vi.mocked(fetch).mock.calls.every(([url]) => url === '/api/v1/kubernetes/west' || url === policyEndpoint)).toBe(true)
})

it('rechecks access on an unsuccessful attach and reconnects to the same agent only on request', async () => {
  const w = await detail('[data-testid=kube-agent]')
  const first = socket
  socket.receive({ error: 'Terminal unavailable' })
  await flushPromises()
  expect(w.emitted('reauthorize')).toHaveLength(1)
  expect(socket).toBe(first)
  expect(w.get('#kube-command').attributes('disabled')).toBeUndefined()
  await w.findAll('#panel-terminal button').find(b => b.text() === 'Reconnect')!.trigger('click')
  await vi.dynamicImportSettled()
  expect(socket).not.toBe(first)
  expect(socket.sent()).toEqual([])
  socket.receive({ ready: true })
  expect(socket.sent().at(-1)).toEqual({ data: btoa('exec codex\r') })
})

it('cancels a pending attach synchronously before the lazy terminal can open its socket', async () => {
  const w = await workspace()
  const tab = w.getComponent(TerminalTab)
  const open = vi.spyOn(tab.props('cluster')!.api, 'terminal')
  const click = w.get(start).trigger('click')
  expect(tab.props('cluster')?.attached).toBe(true)
  tab.vm.disconnect()
  expect(tab.props('cluster')?.attached).toBe(false)
  await click
  await vi.dynamicImportSettled()
  expect(open).not.toHaveBeenCalled()
  expect(w.get('#kube-command').attributes('disabled')).toBeUndefined()
})
