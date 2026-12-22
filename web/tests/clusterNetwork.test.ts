import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { nextTick } from 'vue'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { useConfirmState } from '../src/composables/useConfirm'
import { usePolicies } from '../src/composables/usePolicies'
import { useStats } from '../src/composables/useStats'
import { useToasts } from '../src/composables/useToasts'
import { clusterRuleTarget } from '../src/lib/network'
import NetworkView from '../src/views/NetworkView.vue'

vi.mock('../src/composables/useStats', () => ({ useStats: vi.fn() }))
vi.mock('../src/composables/usePolicies', () => ({ usePolicies: vi.fn() }))

const cluster = { name: 'workbench', role: 'viewer' } as const
const operator = { name: 'workbench', role: 'operator' } as const
const sandboxId = '1'.repeat(32)
const connection = {
  sandboxId, sandboxName: 'dev', host: '192.0.2.1', sni: 'api.example.test', port: 443, allowed: true,
  count: '16', rule: '*.example.test', ruleId: 'r1', reason: 'policy match', firstSeenMs: '123000', lastSeenMs: '127000',
  bytesUp: '123', bytesDown: '456', durationMs: '42',
}
const dns = { sandboxId, sandboxName: 'dev', host: 'blocked.test', count: '3', reason: 'default deny' }
const other = { ...dns, sandboxId: '2'.repeat(32), sandboxName: 'other', host: 'other.test' }
const denied = { ...dns, host: 'registry.npmjs.org', port: 0 }
const allowed = { ...connection, sni: 'api.anthropic.com', rule: 'api.anthropic.com:443' }
const endpoint = '/api/v1/rpc/Policies/AddRules?cluster=workbench'
const streams: Source[] = []
class Source extends EventTarget {
  constructor(readonly url: string) { super(); streams.push(this) }
  close = vi.fn()
  send(event: string, payload: unknown) {
    this.dispatchEvent(new MessageEvent(event, { data: JSON.stringify(payload) }))
  }
}

enableAutoUnmount(afterEach)
beforeEach(() => {
  streams.length = 0
  vi.stubGlobal('EventSource', Source)
  vi.stubGlobal('requestAnimationFrame', (cb: FrameRequestCallback) => cb(0))
  vi.stubGlobal('fetch', vi.fn())
})
afterEach(() => {
  useConfirmState().answer(false)
  vi.unstubAllGlobals()
})

it('only offers exact public DNS names for lookups and HTTPS', () => {
  const max = 'a'.repeat(63) + '.' + 'b'.repeat(60) + '.org'
  expect(clusterRuleTarget({ host: max })).toBe(max)
  expect(clusterRuleTarget({ host: 'cdn-1.github.com', port: 443 })).toBe('cdn-1.github.com')
  for (const host of [
    '', 'host', 'localhost', 'foo.localhost', 'host.docker.internal', 'foo.local', 'kubernetes.default.svc',
    'metadata.google.internal', 'metadata.azure.com', 'secret.lan', 'domain.invalid', 'foo.test', 'a.example',
    'foo.onion', '192.0.2.1', '2001:db8::1', '127.1', '0x7f.0x1', 'host.123',
    'UPPER.org', 'tést.org', '*.org', 'a.com,b.org', 'bad-.com', '-bad.com', 'a..org', 'a.com.',
    '_srv.org', 'a.com:443', 'https://a.com', 'a/b.org', 'a.org\n', 'a'.repeat(64) + '.org', max + 's',
  ]) expect(clusterRuleTarget({ host }), host).toBeNull()
  expect(clusterRuleTarget({ ...allowed, host: '' })).toBeNull()
  expect(clusterRuleTarget({ ...allowed, sni: '*.github.com' })).toBeNull()
  expect(clusterRuleTarget({ ...allowed, port: 80 })).toBeNull()
})

it('confirms a fleet DNS override for the exact sandbox and never rewrites past decisions', async () => {
  const w = mount(NetworkView, { props: { cluster: operator } })
  streams[0]!.send('snapshot', { entries: [denied, { ...denied, sandboxId: other.sandboxId, sandboxName: other.sandboxName }] })
  await nextTick()
  await w.get('select').setValue(other.sandboxId)
  const { pending, answer } = useConfirmState()
  await w.get('tbody button').trigger('click')
  expect(pending.value).toMatchObject({ title: 'Allow host?', detail: denied.host, confirmLabel: 'Allow host' })
  expect(pending.value?.message).toContain('other only on workbench')
  expect(pending.value?.message).toContain('replaces any previous override')
  expect(pending.value?.message).toContain('443')
  answer(false)
  await flushPromises()
  expect(fetch).not.toHaveBeenCalled()
  vi.mocked(fetch).mockResolvedValueOnce(Response.json({ rules: [
    { sandboxId: other.sandboxId, decision: 'DECISION_ALLOW', resource: denied.host },
  ] }))
  await w.get('tbody button').trigger('click')
  answer(true)
  await flushPromises()
  expect(fetch).toHaveBeenCalledExactlyOnceWith(endpoint, expect.objectContaining({
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-SBX-Request': '1' },
  }))
  expect(JSON.parse(String(vi.mocked(fetch).mock.calls[0]![1]?.body))).toEqual({
    sandbox: other.sandboxId, decision: 'DECISION_ALLOW', resources: [denied.host],
  })
  expect(w.get('tbody .verdict').text()).toBe('block')
  expect(w.text()).toContain('past requests')
  expect(usePolicies).not.toHaveBeenCalled()
  expect(useStats).not.toHaveBeenCalled()
})

it('uses the displayed TLS name in the sandbox drawer and locks all rows for one pending override', async () => {
  const w = mount(NetworkView, { props: { cluster: operator, sandboxId } })
  streams[0]!.send('snapshot', { entries: [allowed, { ...denied, host: allowed.sni }, other] })
  await nextTick()
  expect(w.get('tbody button').text()).toBe('Block host')
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('past traffic')
  await w.get('dialog .btn-danger').trigger('click')
  const { pending, answer } = useConfirmState()
  expect(pending.value).toMatchObject({ detail: allowed.sni, danger: true, confirmLabel: 'Block host' })
  expect(fetch).not.toHaveBeenCalled()
  let finish!: (response: Response) => void
  vi.mocked(fetch).mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
  answer(true)
  await flushPromises()
  expect(w.findAll('tbody button:disabled')).toHaveLength(2)
  expect(w.find('dialog[open]').exists()).toBe(false)
  await w.get('tbody tr').trigger('click')
  expect(w.findAll('.drawer-actions button:disabled')).toHaveLength(2)
  expect(fetch).toHaveBeenCalledExactlyOnceWith(endpoint, expect.anything())
  expect(JSON.parse(String(vi.mocked(fetch).mock.calls[0]![1]?.body))).toEqual({
    sandbox: sandboxId, decision: 'DECISION_DENY', resources: [allowed.sni],
  })
  finish(Response.json({ message: 'Operator access required' }, { status: 403 }))
  await flushPromises()
  expect(useToasts().toasts.value.at(-1)).toMatchObject({ kind: 'error', text: 'Operator access required' })
  expect(fetch).toHaveBeenCalledTimes(1)
})

it('disables changes on historical records for a retained sandbox', async () => {
  const box = { id: sandboxId, name: 'dev', state: 'retained', createdAt: 123, saveMode: 'disk' } as const
  const w = mount(NetworkView, { props: { sandboxId, cluster: {
    name: 'workbench', operator: true, disabled: false, box,
  } } })
  streams[0]!.send('snapshot', { entries: [denied] })
  await nextTick()
  expect(w.text()).toContain('Restore and start')
  expect(w.find('tbody button:disabled').exists()).toBe(true)
  await w.get('tbody tr').trigger('click')
  expect(w.findAll('.drawer-actions button:disabled')).toHaveLength(2)
})

it('keeps invalid and redacted rows read only even for an operator', async () => {
  const w = mount(NetworkView, { props: { cluster: operator } })
  streams[0]!.send('snapshot', { entries: [dns, { ...denied, sandboxId: '' }, { ...allowed, sni: '' },
    { ...denied, host: '', reason: 'Destination redacted' }, { ...allowed, port: 8080 }] })
  await nextTick()
  expect(w.find('tbody button').exists()).toBe(false)
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('Read only')
  expect(w.find('.drawer-actions').exists()).toBe(false)
})

it.each(['unmount', 'viewer', 'cluster', 'sandbox', 'expired row', 'TLS name', 'stream error'])(
  'rejects an old confirmation after a change to %s', async change => {
    const w = mount(NetworkView, { props: { cluster: operator, sandboxId } })
    const stream = streams[0]!
    stream.send('snapshot', { entries: [allowed] })
    await nextTick()
    await w.get('tbody button').trigger('click')
    const { pending, answer } = useConfirmState()
    expect(pending.value?.detail).toBe(allowed.sni)
    if (change === 'unmount') w.unmount()
    if (change === 'viewer') await w.setProps({ cluster })
    if (change === 'cluster') await w.setProps({ cluster: { ...operator, name: 'east' } })
    if (change === 'sandbox') await w.setProps({ sandboxId: other.sandboxId })
    if (change === 'expired row') stream.send('snapshot', {})
    if (change === 'TLS name') stream.send('snapshot', { entries: [{ ...allowed, sni: 'other.org' }] })
    if (change === 'stream error') stream.send('error', { message: 'Access changed' })
    answer(true)
    await flushPromises()
    expect(fetch).not.toHaveBeenCalled()
  })

it('uses scoped LogResponse snapshots and live aggregates with the standard read-only drawer', async () => {
  const w = mount(NetworkView, { props: { sandboxId, cluster } })
  expect(streams.map(s => s.url)).toEqual(['/api/v1/stream/network?limit=200&sandbox=' + sandboxId + '&cluster=workbench'])
  const stream = streams[0]!
  stream.send('snapshot', { entries: [connection, dns, other] })
  stream.send('entry', other)
  stream.send('entry', { ...connection, count: '7' })
  await nextTick()
  expect(w.get('.count').text()).toBe('2 of 2')
  expect(w.get('thead').text()).toContain('Destination')
  expect(w.get('thead').text()).toContain('Rule')
  expect(w.get('tbody').text()).toContain('api.example.test:443')
  expect(w.get('tbody').text()).toContain('blocked.test (dns)')
  expect(w.get('tbody').text()).toContain('default deny')
  expect(w.text()).not.toContain('other.test')
  expect(w.find('select, tbody button').exists()).toBe(false)
  const search = w.get('input[type=search]')
  for (const query of ['API.EXAMPLE', '*.example', 'policy match', '192.0.2.1']) {
    await search.setValue(query)
    expect(w.get('.count').text()).toBe('1 of 2')
    expect(w.get('tbody td:nth-child(4)').text()).toBe('23')
  }
  await w.get('tbody tr').trigger('click')
  const drawer = w.get('dialog')
  for (const text of ['dev', '192.0.2.1', '443', 'api.example.test', '*.example.test (r1)', 'policy match', 'Sent / received', 'Time open']) {
    expect(drawer.text()).toContain(text)
  }
  expect(drawer.text()).not.toMatch(/Allow host|Block host/)
  stream.send('snapshot', { entries: [connection] })
  await nextTick()
  expect(w.get('tbody td:nth-child(4)').text()).toBe('16')
  stream.send('snapshot', {})
  await nextTick()
  expect(w.text()).toContain('No connections yet')
  expect(drawer.text()).toBe('')
  expect(useStats).not.toHaveBeenCalled()
  expect(usePolicies).not.toHaveBeenCalled()
  expect(fetch).not.toHaveBeenCalled()
})

it('filters all sandboxes on one cluster stream and identifies missing legacy destinations', async () => {
  const w = mount(NetworkView, { props: { cluster } })
  expect(streams.map(s => s.url)).toEqual(['/api/v1/stream/network?limit=200&cluster=workbench'])
  streams[0]!.send('snapshot', { entries: [connection, other, { ...dns, host: '', port: 80 }] })
  await nextTick()
  expect(w.get('thead').text()).toContain('Sandbox')
  expect(w.findAll('tbody tr')).toHaveLength(3)
  await w.get('select').setValue(sandboxId)
  await w.findAll('[aria-label=Verdict] button')[1]!.trigger('click')
  expect(w.get('.count').text()).toBe('1 of 3')
  expect(w.get('tbody').text()).toContain('Destination unavailable (legacy gateway)')
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('Destination unavailable (legacy gateway)')
  expect(w.get('dialog').text()).toContain('80')
  expect(streams).toHaveLength(1)
})

it('distinguishes explicit redaction from a missing legacy host in the table and drawer', async () => {
  const w = mount(NetworkView, { props: { cluster, sandboxId } })
  streams[0]!.send('snapshot', { entries: [{ ...dns, host: '', reason: 'Destination redacted' }] })
  await nextTick()
  expect(w.get('tbody td:nth-child(3)').text()).toBe('Destination redacted')
  await w.get('tbody tr').trigger('click')
  expect(w.get('dialog').text()).toContain('Destination redacted')
  expect(w.text()).not.toContain('legacy gateway')
})

it('does not reopen a departed cluster stream after a delayed reconnect session check', async () => {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  try {
    let finish!: (response: Response) => void
    vi.mocked(fetch).mockImplementation(() => new Promise(resolve => { finish = resolve }))
    const w = mount(NetworkView, { props: { cluster } })
    streams[0]!.send('error', { message: 'Stream ended' })
    await vi.advanceTimersByTimeAsync(1000)
    expect(fetch).toHaveBeenCalledWith('/api/v1/me', expect.anything())
    w.unmount()
    finish(Response.json({ mode: 'hosted', standalone: true }))
    await vi.advanceTimersByTimeAsync(0)
    expect(streams).toHaveLength(1)
  } finally {
    vi.useRealTimers()
  }
})

const get = '/api/v1/rpc/Policies/Get?cluster=workbench'
const remove = '/api/v1/rpc/Policies/RemoveRules?cluster=workbench'
const detail = {
  name: 'workbench', operator: true, disabled: false,
  box: { id: sandboxId, name: 'dev', state: 'running', createdAt: 123, saveMode: 'disk', policy: 'agent-https' },
} as const
const inherited = {
  id: 'a'.repeat(32), resource: 'api.anthropic.com:443', origin: 'default', policy: 'agent-https', decision: 'DECISION_ALLOW',
}
const own = {
  id: 'b'.repeat(32), resource: 'registry.npmjs.org', origin: 'added', sandboxId, sandboxName: 'dev', decision: 'DECISION_ALLOW',
}
const effective = (...rules: object[]) => Response.json({ name: 'agent-https', builtin: true, rules })
const calls = () => vi.mocked(fetch).mock.calls.map(([url, init]) => [url, JSON.parse(String(init?.body))])
const read = [get, { sandbox: sandboxId }]
const expand = '#network-rules [aria-expanded]'
const add = '#network-rules .heading .btn'
const submit = 'dialog[open] button[type=submit]'

it('adds, atomically edits and removes a rule before any traffic, even without a log snapshot', async () => {
  const edited = { ...own, resource: 'github.com', decision: 'DECISION_DENY', id: 'c'.repeat(32) }
  const empty = () => Response.json({ name: 'deny-all', builtin: true, rules: [] })
  const policy = (rule: object) => Response.json({ name: 'deny-all', builtin: true, rules: [rule] })
  vi.mocked(fetch).mockResolvedValueOnce(empty())
    .mockResolvedValueOnce(Response.json({ rules: [own] })).mockResolvedValueOnce(policy(own))
    .mockResolvedValueOnce(Response.json({ rules: [edited] })).mockResolvedValueOnce(policy(edited))
    .mockResolvedValueOnce(Response.json({ removed: [edited] })).mockResolvedValueOnce(empty())
  const w = mount(NetworkView, { props: { sandboxId, cluster: { ...detail, box: { ...detail.box, policy: 'deny-all', state: 'stopped' } } } })
  await flushPromises()
  expect(calls()).toEqual([read])
  await w.get(expand).trigger('click')
  expect(w.get('#sandbox-rules').text()).toContain('No rules yet')
  await w.get(add).trigger('click')
  await flushPromises()
  for (const value of ['*.npmjs.org', 'metadata.google.internal', 'localhost', '127.0.0.1', 'github.com:443']) {
    await w.get('#rule-host').setValue(value)
    expect(w.get(submit).attributes('disabled')).toBeDefined()
    await w.get('#network-rule-form').trigger('submit')
  }
  expect(calls()).toEqual([read])
  await w.get('#rule-host').setValue(own.resource)
  expect(w.get(submit).attributes('disabled')).toBeUndefined()
  await w.get('#network-rule-form').trigger('submit')
  await flushPromises()
  expect(w.get('#sandbox-rules li').text()).toContain(own.resource + ':443')
  await w.get('#sandbox-rules li button').trigger('click')
  await flushPromises()
  expect(w.get(submit).attributes('disabled')).toBeDefined()
  await w.get('#rule-host').setValue(edited.resource)
  await w.get('[aria-label=Decision] button:last-child').trigger('click')
  expect(w.get('dialog[open]').text()).toContain('will block ' + own.resource)
  await w.get('#network-rule-form').trigger('submit')
  await flushPromises()
  expect(w.get('#sandbox-rules li').text()).toContain('Deny')
  expect(w.get('#sandbox-rules li').text()).not.toContain(own.resource)
  await w.get('#sandbox-rules li button:last-child').trigger('click')
  const { pending, answer } = useConfirmState()
  expect(pending.value).toMatchObject({ title: 'Remove rule?', detail: edited.resource + ':443' })
  answer(true)
  await flushPromises()
  expect(w.get('#sandbox-rules').text()).toContain('No rules yet')
  expect(calls()).toEqual([
    read, [endpoint, { sandbox: sandboxId, resources: [own.resource], decision: own.decision }],
    read, [endpoint + '&replaceId=' + own.id, { sandbox: sandboxId, resources: [edited.resource], decision: edited.decision }],
    read, [remove, { sandbox: sandboxId, id: edited.id }], read,
  ])
})

it('blocks an inherited host and restores it by removing only the shadowing override', async () => {
  const override = { ...own, resource: allowed.sni, decision: 'DECISION_DENY' }
  vi.mocked(fetch).mockResolvedValueOnce(effective(inherited))
    .mockResolvedValueOnce(Response.json({ rules: [override] })).mockResolvedValueOnce(effective(inherited, override))
    .mockResolvedValueOnce(Response.json({ removed: [override] })).mockResolvedValueOnce(effective(inherited))
  const w = mount(NetworkView, { props: { sandboxId, cluster: detail } })
  streams[0]!.send('snapshot', {})
  await flushPromises()
  await w.get(expand).trigger('click')
  expect(w.text()).toContain('No connections yet')
  expect(w.findAll('#sandbox-rules li button').map(b => b.text())).toEqual(['Block host'])
  await w.get('#sandbox-rules li button').trigger('click')
  const { pending, answer } = useConfirmState()
  expect(pending.value?.detail).toBe(inherited.resource)
  answer(true)
  await flushPromises()
  expect(w.findAll('#sandbox-rules li')).toHaveLength(1)
  expect(w.get('#network-rules').text()).toContain('0 allow · 1 deny')
  expect(w.get('#sandbox-rules li').text()).toContain('default allows')
  await w.get('#sandbox-rules li button:last-child').trigger('click')
  expect(pending.value?.title).toBe('Restore default?')
  expect(pending.value?.message).toContain('will allow HTTPS')
  answer(false)
  await flushPromises()
  expect(calls()).toHaveLength(3)
  await w.get('#sandbox-rules li button:last-child').trigger('click')
  answer(true)
  await flushPromises()
  expect(w.get('#network-rules').text()).toContain('1 allow · 0 deny')
  expect(w.get('#sandbox-rules li').text()).toContain('Inherited from agent-https')
  expect(calls()).toEqual([
    read, [endpoint, { sandbox: sandboxId, resources: [allowed.sni], decision: 'DECISION_DENY' }],
    read, [remove, { sandbox: sandboxId, id: override.id }], read,
  ])
})

it('shows viewers the effective rules and no write controls', async () => {
  vi.mocked(fetch).mockResolvedValueOnce(effective(inherited, own))
  const w = mount(NetworkView, { props: { sandboxId, cluster: { ...detail, operator: false } } })
  await flushPromises()
  await w.get(expand).trigger('click')
  expect(w.findAll('#sandbox-rules li')).toHaveLength(2)
  expect(w.find('#sandbox-rules button, ' + add).exists()).toBe(false)
  expect(calls()).toEqual([read])
})

it.each(['cluster', 'guest', 'viewer', 'busy', 'retained', 'unmount'])('cancels stale removal on %s change', async reason => {
  vi.mocked(fetch).mockResolvedValueOnce(effective(own))
  const w = mount(NetworkView, { props: { sandboxId, cluster: detail } })
  await flushPromises()
  await w.get(expand).trigger('click')
  await w.get('#sandbox-rules li button:last-child').trigger('click')
  const { pending, answer } = useConfirmState()
  expect(pending.value).toBeTruthy()
  if (reason === 'cluster') await w.setProps({ cluster: { ...detail, name: 'east' } })
  if (reason === 'guest') await w.setProps({ sandboxId: other.sandboxId })
  if (reason === 'viewer') await w.setProps({ cluster: { ...detail, operator: false } })
  if (reason === 'busy') await w.setProps({ cluster: { ...detail, disabled: true } })
  if (reason === 'retained') await w.setProps({ cluster: { ...detail, box: { ...detail.box, state: 'retained' } } })
  if (reason === 'unmount') w.unmount()
  expect(pending.value).toBeNull()
  answer(true)
  await flushPromises()
  expect(calls()).toEqual([read])
})

it('locks log and rule writes during an edit and reloads the current policy on conflict', async () => {
  let finish!: (response: Response) => void
  const changed = { ...own, id: 'c'.repeat(32), resource: 'github.com' }
  vi.mocked(fetch).mockResolvedValueOnce(effective(own, changed))
    .mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    .mockResolvedValueOnce(effective(changed))
  const w = mount(NetworkView, { props: { sandboxId, cluster: detail } })
  streams[0]!.send('snapshot', { entries: [denied] })
  await flushPromises()
  await w.get(expand).trigger('click')
  await w.get('#sandbox-rules li button').trigger('click')
  await flushPromises()
  await w.get('#rule-host').setValue(changed.resource)
  expect(w.get(submit).attributes('disabled')).toBeDefined()
  expect(w.get('#rule-hint').text()).toContain('already has an override')
  await w.get('#rule-host').setValue(own.resource)
  await w.get('[aria-label=Decision] button:last-child').trigger('click')
  await w.get('#network-rule-form').trigger('submit')
  await flushPromises()
  expect(w.find('#sandbox-rules li button:enabled, tbody button:enabled').exists()).toBe(false)
  expect(w.get(add).attributes('disabled')).toBeDefined()
  finish(Response.json({ message: 'Rule changed' }, { status: 409 }))
  await flushPromises()
  expect(useToasts().toasts.value.at(-1)).toMatchObject({ kind: 'error', text: 'Rule changed' })
  expect(w.get('#sandbox-rules').text()).not.toContain(own.resource)
  expect(w.get('tbody').text()).toContain(own.resource)
  expect(w.get(add).attributes('disabled')).toBeUndefined()
  expect(calls()).toEqual([
    read, [endpoint + '&replaceId=' + own.id, { sandbox: sandboxId, resources: [own.resource], decision: 'DECISION_DENY' }], read,
  ])
})

it('rejects cross-sandbox rules and discards a delayed retry on navigation', async () => {
  let finish!: (response: Response) => void
  vi.mocked(fetch).mockResolvedValueOnce(effective({ ...own, sandboxId: other.sandboxId }))
    .mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
  const w = mount(NetworkView, { props: { sandboxId, cluster: detail } })
  await flushPromises()
  expect(w.get('#network-rules [role=alert]').text()).toContain('Could not verify')
  expect(w.get(add).attributes('disabled')).toBeDefined()
  expect(w.text()).not.toContain(own.resource)
  await w.get('[aria-label="Refresh rules"]').trigger('click')
  await flushPromises()
  const signal = vi.mocked(fetch).mock.calls.at(-1)?.[1]?.signal
  await w.setProps({ cluster: { ...detail, name: 'east' } })
  expect(signal?.aborted).toBe(true)
  finish(effective(own))
  await flushPromises()
  expect(w.find('#network-rules').exists()).toBe(false)
  expect(calls()).toEqual([read, read])
})

it('drops a draft when a sandbox becomes busy and does not revive it on recovery', async () => {
  vi.mocked(fetch).mockResolvedValueOnce(effective(own))
  const w = mount(NetworkView, { props: { sandboxId, cluster: detail } })
  await flushPromises()
  await w.get(add).trigger('click')
  await flushPromises()
  await w.get('#rule-host').setValue('github.com')
  await w.setProps({ cluster: { ...detail, disabled: true } })
  expect(w.get(add).attributes('disabled')).toBeDefined()
  await w.setProps({ cluster: detail })
  expect(w.find('#network-rule-form').exists()).toBe(false)
  expect(calls()).toEqual([read])
})
