import { enableAutoUnmount, mount } from '@vue/test-utils'
import { nextTick, reactive } from 'vue'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { kubernetes, type ClusterEvent, type ClusterSandbox } from '../src/api/kubernetes'
import ActivityFeed from '../src/components/ActivityFeed.vue'
import { clusterSandbox, type ClusterDetail } from '../src/composables/useClusterDetail'
import { resetMe } from '../src/composables/useMe'
import { applySnapshot, resetStats } from '../src/composables/useStats'
import { absolute } from '../src/lib/format'
import ActivityTab from '../src/views/sandbox/ActivityTab.vue'
import LogsTab from '../src/views/sandbox/LogsTab.vue'

const box: ClusterSandbox = { id: 'a'.repeat(32), name: 'alpha', state: 'running', createdAt: 100 }
const sandbox = clusterSandbox(box, 'base')
const events: ClusterEvent[] = [
  { at: 104, kind: 'exec', message: 'Command exited 17' },
  { at: 103, kind: 'network', message: 'Allowed DNS lookup' },
  { at: 103, kind: 'exec', message: 'Command exited 0' },
  { at: 102, kind: 'terminal', message: 'Terminal connected' },
  { at: 101, kind: 'lifecycle', message: 'Ready' },
]
function journal(records = events): ClusterDetail {
  return reactive({
    api: kubernetes({ name: 'lab', role: 'viewer' }), name: 'lab', operator: false, disabled: false,
    live: false, agent: undefined, attached: false, executing: false,
    reauthorize: vi.fn(), setAttached: vi.fn(), setExecuting: vi.fn(),
    box, events: [...records], loadingEvents: false, eventError: '', refreshEvents: vi.fn(async () => {}),
  })
}

const streams: Source[] = []
class Source extends EventTarget {
  constructor(readonly url: string) { super(); streams.push(this) }
  onopen?: () => void
  close = vi.fn()
  send(type: string, data: unknown) {
    this.dispatchEvent(new MessageEvent(type, { data: JSON.stringify(data) }))
  }
}

enableAutoUnmount(afterEach)
beforeEach(() => {
  streams.length = 0
  resetMe({ mode: 'local' })
  vi.stubGlobal('EventSource', Source)
  vi.stubGlobal('fetch', vi.fn())
  vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => cb(0))
})
afterEach(() => {
  resetStats()
  resetMe()
  vi.unstubAllGlobals()
})

it('tails the sanitized journal in reverse display order without mutating the shared snapshot', async () => {
  const cluster = journal()
  const w = mount(LogsTab, { props: { sandbox, cluster } })
  expect(w.text()).toContain('sanitized journal')
  expect(w.text()).toContain('Raw console and daemon logs')
  expect(w.find('.segmented, .live').exists()).toBe(false)
  expect(w.findAll('.kind').map(k => k.text())).toEqual(['lifecycle', 'terminal', 'exec', 'network', 'exec'])
  expect(w.get('time').attributes('title')).toBe(absolute(new Date(101000)))
  expect(cluster.events).toEqual(events)
  await w.get('select').setValue('exec')
  expect(w.get('.count').text()).toBe('2 of 5')
  await w.get('input').setValue(' ExItEd 17 ')
  expect(w.get('.count').text()).toBe('1 of 5')
  expect(w.get('.line').text()).toContain('Command exited 17')
  await w.get('input').setValue('network')
  expect(w.text()).toContain('No lines match')
  await w.get('select').setValue('')
  expect(w.get('.line').text()).toContain('Allowed DNS lookup')
  await w.get('input').setValue('')
  await w.get('select').setValue('network')
  cluster.events = events.filter(e => e.kind !== 'network')
  await nextTick()
  expect(w.get('select').element.value).toBe('network')
  expect(w.get('.count').text()).toBe('0 of 4')
  expect(w.text()).toContain('No lines match')
  expect(streams).toHaveLength(0)
  expect(fetch).not.toHaveBeenCalled()
})

it('follows an already loaded journal, pauses on scroll and resumes at the latest matching event', async () => {
  const cluster = journal()
  const w = mount(LogsTab, { props: { sandbox, cluster } })
  const log = w.get<HTMLElement>('[role="log"]')
  let height = 600
  Object.defineProperties(log.element, { scrollHeight: { get: () => height }, clientHeight: { value: 100 } })
  await nextTick()
  expect(log.element.scrollTop).toBe(600)
  await w.get('select').setValue('exec')
  log.element.scrollTop = 20
  await log.trigger('scroll')
  height = 700
  cluster.events = [{ kind: 'exec', at: 105, message: 'Command exited 7' }, ...events]
  await nextTick()
  await nextTick()
  expect(log.element.scrollTop).toBe(20)
  expect(w.get('.count').text()).toBe('3 of 6')
  await w.get('.jump').trigger('click')
  expect(log.element.scrollTop).toBe(700)
  expect(w.find('.jump').exists()).toBe(false)
  height = 800
  cluster.events = [...events]
  await nextTick()
  await nextTick()
  expect(log.element.scrollTop).toBe(800)
  expect(w.get('.count').text()).toBe('2 of 5')
})

it('shows non-network activity newest first and recognizes only broker command exits', async () => {
  const cluster = journal([...events,
    { at: 100, kind: 'recovery', message: 'Command exited 1' },
    { at: 100, kind: 'exec', message: 'Command exited 256' },
    { at: 100, kind: 'exec', message: 'Command exited 2 <b>unexpected</b>' },
  ])
  const w = mount(ActivityTab, { props: { sandbox: { ...sandbox, monitor: 'unsupported' }, cluster } })
  expect(w.getComponent(ActivityFeed).props('cluster')).toBe(cluster)
  expect(w.text()).not.toMatch(/Upgrade|Allowed DNS|network|running|Session/)
  expect(w.get('.count').text()).toBe('7 of 7')
  expect(w.findAll('tbody tr').map(row => row.get('td:nth-child(3)').text())).toEqual(['17', '0', '—', '—', '—', '—', '—'])
  expect(w.get('tbody .danger-text').text()).toBe('17')
  expect(w.get('tbody').text()).toContain('<b>unexpected</b>')
  expect(w.find('tbody b').exists()).toBe(false)
  await w.get('input[type="checkbox"]').setValue(true)
  expect(w.get('.count').text()).toBe('1 of 7')
  await w.get('input[type="search"]').setValue(' TERMINAL ')
  expect(w.text()).toContain('Nothing matches')
  await w.get('input[type="checkbox"]').setValue(false)
  expect(w.get('tbody').text()).toContain('Terminal connected')
  cluster.events = events.filter(e => e.kind === 'network')
  await nextTick()
  expect(w.text()).toContain('No recent activity')
  expect(streams).toHaveLength(0)
  expect(fetch).not.toHaveBeenCalled()
})

it('shares feed filters and details across a full activity history even with 80 newer network records', async () => {
  const network = Array.from({ length: 80 }, (_, i) => ({ at: 200 - i, kind: 'network', message: 'Allowed DNS lookup' }))
  const activity = Array.from({ length: 79 }, (_, i) => ({ at: 100 - i, kind: 'terminal', message: 'Terminal connected' }))
  const cluster = journal([...network, ...activity, { at: 1, kind: 'exec', message: 'Command exited 7' }])
  const w = mount(ActivityTab, { props: { sandbox, cluster } })
  const feed = w.getComponent(ActivityFeed)
  expect(feed.get('.count').text()).toBe('80 of 80')
  expect(feed.findAll('tbody tr')).toHaveLength(80)
  expect(feed.get('select').text()).not.toContain('network')
  await feed.get('select').setValue('exec')
  expect(feed.get('.count').text()).toBe('1 of 80')
  await feed.get('input[type="checkbox"]').setValue(true)
  await feed.get('tbody tr').trigger('click')
  expect(feed.get('dialog').text()).toContain('Command exited 7')
  expect(feed.get('dialog').text()).not.toMatch(/PID|Arguments|Directory|User/)
  const latest = { at: 201, kind: 'exec', message: 'Command exited 2' }
  cluster.events = [latest, latest, ...network, ...activity.slice(2), { at: 1, kind: 'exec', message: 'Command exited 7' }]
  await nextTick()
  expect(feed.get('.count').text()).toBe('3 of 80')
  expect(feed.get('tr.selected').text()).toContain('Command exited 7')
  expect(streams).toHaveLength(0)
  expect(fetch).not.toHaveBeenCalled()
})

it('uses the parent refresh and keeps previous results through loading and error states', async () => {
  const cluster = journal([])
  cluster.loadingEvents = true
  const logs = mount(LogsTab, { props: { sandbox, cluster } })
  const activity = mount(ActivityTab, { props: { sandbox, cluster } })
  for (const w of [logs, activity]) {
    expect(w.find('[aria-busy="true"]').exists()).toBe(true)
    expect(w.get('button[aria-label="Refresh events"]').attributes('disabled')).toBeDefined()
  }
  cluster.events = [...events]
  await nextTick()
  expect(logs.get('.line').text()).toContain('Ready')
  expect(activity.get('tbody').text()).toContain('Ready')
  cluster.loadingEvents = false
  cluster.eventError = 'Could not refresh'
  await nextTick()
  for (const w of [logs, activity]) {
    expect(w.get('[role="alert"]').text()).toBe(cluster.eventError)
    expect(w.text()).toContain('Ready')
    await w.get('button[aria-label="Refresh events"]').trigger('click')
  }
  expect(cluster.refreshEvents).toHaveBeenCalledTimes(2)
  expect(streams).toHaveLength(0)
  expect(fetch).not.toHaveBeenCalled()
})

it('keeps local log replay, source and field filters, and closes the stream when switching to a cluster', async () => {
  const w = mount(LogsTab, { props: { sandbox } })
  const source = streams[0]!
  expect(source.url).toBe('/api/v1/stream/logs/' + sandbox.id + '?tail=2000')
  source.onopen!()
  source.send('entry', { source: 'SANDBOX_LOG_SOURCE_CONSOLE', text: 'hello' })
  source.send('entry', { source: 'SANDBOX_LOG_SOURCE_DAEMON', fields: { pid: '12' } })
  await nextTick()
  expect(w.findAll('.line')).toHaveLength(2)
  await w.get('input').setValue('pid=12')
  expect(w.get('.line').text()).toContain('daemon')
  await w.findAll('.segmented button')[1]!.trigger('click')
  expect(w.text()).toContain('No lines match')
  await w.get('input').setValue('')
  expect(w.get('.line').text()).toContain('hello')
  source.onopen!()
  await nextTick()
  expect(w.text()).toContain('Nothing logged yet')
  await w.setProps({ cluster: journal() })
  expect(source.close).toHaveBeenCalledOnce()
  expect(w.findAll('.line')).toHaveLength(events.length)
})

it('keeps the local warning, process folding, session filters and drawer scoped to the local feed', async () => {
  const w = mount(ActivityTab, { props: { sandbox: { ...sandbox, monitor: 'unsupported' } } })
  expect(w.text()).toContain('Upgrade')
  const stream = streams.find(s => s.url === '/api/v1/stream/activity?limit=2000&sandbox=' + sandbox.id)!
  stream.onopen!()
  stream.send('event', { sandbox: sandbox.id, seq: '1', exec: { pid: 42, session: 'agent', argv: ['ls', '-la'], cwd: '/workspace' } })
  stream.send('event', { sandbox: sandbox.id, seq: '2', exit: { pid: 42, execSeq: '1', code: 2, durationMs: '24' } })
  await nextTick()
  expect(w.get('tbody').text()).toContain('24ms')
  await w.get('select').setValue('shell')
  expect(w.get('.count').text()).toBe('0 of 1')
  await w.get('select').setValue('agent')
  await w.get('input[type="search"]').setValue('workspace')
  await w.get('input[type="checkbox"]').setValue(true)
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('ls -la')
  expect(w.get('dialog').text()).toContain('exit 2 after 24ms')
  const before = streams.length
  await w.setProps({ cluster: journal() })
  expect(stream.close).toHaveBeenCalledOnce()
  expect(streams).toHaveLength(before)
  expect(w.text()).not.toContain('ls -la')
  expect(w.get('.count').text()).toBe('4 of 4')
})

it('keeps the global local feed searchable by sandbox with lost-event details', async () => {
  applySnapshot({ sandboxes: [sandbox, { id: 'b', name: 'beta' }] })
  const w = mount(ActivityFeed)
  const stream = streams.find(s => s.url === '/api/v1/stream/activity?limit=2000')!
  stream.onopen!()
  stream.send('event', { sandbox: sandbox.id, seq: '1', exec: { pid: 42, argv: ['ls'] } })
  stream.send('event', { sandbox: 'b', seq: '1', lost: { count: '3', reason: 'kernel' } })
  await nextTick()
  expect(w.get('select').text()).toContain('beta')
  await w.get('input[type="search"]').setValue('alpha')
  expect(w.get('.count').text()).toBe('1 of 2')
  expect(w.get('tbody').text()).toContain('alpha')
  await w.get('input[type="search"]').setValue('')
  await w.get('select').setValue('b')
  expect(w.get('tbody').text()).toContain('3 events lost')
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('kernel audit backlog')
})
