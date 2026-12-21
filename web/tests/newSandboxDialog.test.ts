import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'

vi.mock('../src/composables/usePolicies', () => ({ usePolicies: () => ({ policies: [{ name: 'balanced' }], loaded: { value: true }, error: { value: null }, defaultPolicy: { value: null } }) }))

const stopped = { id: '012345abcdef', name: 'project-claude', state: 'STATE_STOPPED', reused: false }
const running = { ...stopped, state: 'STATE_RUNNING' }
const generation = 'a1'.repeat(16)
const local = '/api/v1/creations'
const remote = `/api/v1/hosts/lab/${generation}/creations`

enableAutoUnmount(afterEach)
afterEach(() => {
  history.replaceState(null, '', '/')
  vi.useRealTimers()
  localStorage.removeItem('sbx.creation.seen')
  vi.unstubAllGlobals()
  vi.resetModules()
})

async function dialog(mode: 'local' | 'remote' | 'hosted' = 'local') {
  if (mode === 'remote') history.replaceState(null, '', `/fleet/lab/${generation}/`)
  const { resetMe } = await import('../src/composables/useMe')
  resetMe(mode === 'hosted' ? { mode, tenant: 't1' } : { mode: 'local' })
  const { default: NewSandboxDialog } = await import('../src/components/NewSandboxDialog.vue')
  const { toasts } = (await import('../src/composables/useToasts')).useToasts()
  const fetch = vi.fn<typeof window.fetch>()
  vi.stubGlobal('fetch', fetch)
  if (mode !== 'hosted') fetch.mockResolvedValueOnce(Response.json([])) // Saved blueprints
  const w = mount(NewSandboxDialog, { props: { open: true } })
  await flushPromises()
  fetch.mockClear()
  if (mode !== 'hosted') await w.get('#ns-workspace').setValue(' /work/project ')
  const submit = async () => {
    await w.get('form').trigger('submit')
    await flushPromises()
  }
  const calls = () => fetch.mock.calls.map(([url, init]) => [url, init?.method, init?.body && JSON.parse(String(init.body))])
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  return { w, fetch, submit, calls, toasts }
}

const job = {
  id: 'b'.repeat(32), stage: 'List', template: 'claude', startedAtMs: Date.now() - 60_000,
  downloadedBytes: 0, totalBytes: 0, cloneQueued: false,
}
const download = { ...job, stage: 'Create', downloadedBytes: 2_500_000, totalBytes: 10_000_000 }
const done = { ...job, stage: 'Done', sandbox: running }
const accepted = (body: object) => Response.json(body, { status: 202 })
async function tick(ms = 1000) {
  await vi.advanceTimersByTimeAsync(ms)
  await flushPromises()
}

it.each(['local', 'remote', 'hosted'] as const)('submits one keepalive POST and polls on the same %s target', async mode => {
  const { w, fetch, submit, calls, toasts } = await dialog(mode)
  const base = mode === 'remote' ? remote : local
  const body = mode === 'hosted' ? { template: 'claude' } : { template: 'claude', workspace: '/work/project' }
  fetch.mockResolvedValueOnce(accepted(job))
    .mockResolvedValueOnce(Response.json({ ...job, stage: 'Start', sandbox: stopped }))
    .mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(fetch).toHaveBeenCalledWith(base, expect.objectContaining({
    keepalive: true, credentials: 'same-origin', headers: { 'Content-Type': 'application/json', 'X-SBX-Request': '1' },
  }))
  expect(w.get('[aria-current=step]').text()).toBe('Check host')
  expect(w.text()).toContain('You can close this tab')
  await submit()
  await tick()
  expect(w.get('[aria-current=step]').text()).toBe('Start VM')
  expect(w.get('[type=submit]').attributes('disabled')).toBeDefined()
  await tick()
  expect(calls()).toEqual([
    [base, 'POST', body], [base + '/' + job.id, 'GET', undefined], [base + '/' + job.id, 'GET', undefined],
  ])
  expect(w.emitted('created')).toEqual([[running]])
  expect(toasts.value).toMatchObject([{ kind: 'success', text: expect.stringContaining('started') }])
})

it('waits for acceptance before saying the tab can close and keeps polling after Hide', async () => {
  const { w, fetch, submit, calls } = await dialog('remote')
  const { creation, lastCreation } = await import('../src/composables/useSandboxCreation')
  let finish!: (response: Response) => void
  fetch.mockReturnValueOnce(new Promise(resolve => { finish = resolve })).mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(w.text()).toContain('Keep this tab open')
  expect(w.text()).not.toContain('You can close')
  expect(w.get('.actions button').text()).toBe('Hide')
  await w.get('.actions button').trigger('click')
  await w.setProps({ open: false })
  finish(accepted(download))
  await flushPromises()
  expect(creation.value?.background).toBe(true)
  await tick()
  expect(calls().map(c => c[0])).toEqual([remote, remote + '/' + job.id])
  expect(w.emitted('created')).toBeUndefined()
  expect(lastCreation.value?.sandbox).toEqual(running)
})

it('uses decimal MB and a measured percentage, and distinguishes disk building from a finished download', async () => {
  const { w, fetch, submit } = await dialog()
  fetch.mockResolvedValueOnce(accepted(download))
    .mockResolvedValueOnce(Response.json({ ...download, downloadedBytes: 9_999_999 }))
    .mockResolvedValueOnce(Response.json({ ...download, downloadedBytes: download.totalBytes }))
    .mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(w.get('[role=timer]').text()).toMatch(/^1:\d\d$/)
  expect(w.get('[role=progressbar]').attributes('aria-valuenow')).toBe('25')
  expect(w.text()).toContain('2.5 MB / 10.0 MB · 25%')
  await tick()
  expect(w.text()).not.toContain('100%')
  await tick()
  expect(w.text()).toContain('Download complete')
  expect(w.text()).toContain('Preparing the guest disk')
  expect(w.get('[role=progressbar]').attributes('aria-valuenow')).toBe('100')
  expect(w.emitted('created')).toBeUndefined()
  await tick()
  expect(w.emitted('created')).toEqual([[running]])
})

it.each([0, 3_000_000])('never invents a percentage for unknown or cached sizes (%i bytes)', async downloadedBytes => {
  const { w, fetch, submit } = await dialog()
  fetch.mockResolvedValueOnce(accepted({ ...download, downloadedBytes, totalBytes: 0 })).mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(w.get('[role=progressbar]').attributes('aria-valuenow')).toBeUndefined()
  expect(w.text()).not.toContain('%')
  if (downloadedBytes) expect(w.text()).toContain('3.0 MB downloaded')
  await tick()
})

it('explains missing counters on older hosts without suggesting the image is cached', async () => {
  const { w, fetch, submit } = await dialog()
  fetch.mockResolvedValueOnce(accepted({ ...job, stage: 'Create', progressUnavailable: true }))
    .mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(w.text()).toContain('Progress unavailable on this host')
  expect(w.text()).not.toContain('%')
  await tick()
})

it('recovers from a dropped poll and a service outage without submitting again or losing counters', async () => {
  const { w, fetch, submit, calls } = await dialog()
  fetch.mockResolvedValueOnce(accepted(download)).mockRejectedValueOnce(Error('offline'))
    .mockResolvedValueOnce(Response.json({}, { status: 503 })).mockResolvedValueOnce(Response.json(done))
  await submit()
  await tick()
  expect(w.text()).toContain('Reconnecting')
  expect(w.text()).toContain('25%')
  await tick(3000)
  expect(calls().map(c => c[1])).toEqual(['POST', 'GET', 'GET', 'GET'])
  expect(w.emitted('created')).toEqual([[running]])
})

it('reattaches on conflict without opening another request or losing the new input', async () => {
  const { w, fetch, submit, calls } = await dialog('remote')
  await w.get('#ns-name').setValue('other')
  fetch.mockResolvedValueOnce(Response.json({}, { status: 409 }))
    .mockResolvedValueOnce(Response.json({ job: download })).mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(w.text()).toContain('already running')
  await tick()
  expect(calls().map(c => c[0])).toEqual([remote, remote, remote + '/' + job.id])
  expect(w.get<HTMLInputElement>('#ns-name').element.value).toBe('other')
  expect(w.emitted('created')).toBeUndefined()
  expect(w.get('[role=alert]').text()).toContain('not submitted')
})

it('opens a reused sandbox without attempting to start it', async () => {
  const { w, fetch, submit, toasts } = await dialog()
  const existing = { ...stopped, reused: true }
  fetch.mockResolvedValueOnce(accepted({ ...done, sandbox: existing }))
  await submit()
  expect(fetch).toHaveBeenCalledTimes(1)
  expect(w.emitted('created')).toEqual([[existing]])
  expect(toasts.value).toMatchObject([{ kind: 'info', text: expect.stringContaining('Existing sandbox') }])
})

it('encodes the hosted repository only in the query and reports queued cloning', async () => {
  const { w, fetch, submit, calls, toasts } = await dialog('hosted')
  const repository = 'https://example.org/acme/demo.git?ref=main&tag=v1'
  await w.get('#ns-repo').setValue(repository)
  await w.get('#ns-name').setValue('fresh')
  fetch.mockResolvedValueOnce(accepted({ ...done, cloneQueued: true }))
  await submit()
  expect(calls()).toEqual([[local + '?' + new URLSearchParams({ repository }), 'POST', { template: 'claude', name: 'fresh' }]])
  expect(toasts.value).toMatchObject([{ kind: 'info', text: expect.stringContaining('clone queued') }])
})

it.each([true, false])('keeps input and an inline failure, with optional sandbox (%s)', async exists => {
  const { w, fetch, submit, toasts } = await dialog()
  await w.get('#ns-name').setValue('demo')
  fetch.mockResolvedValueOnce(accepted(job)).mockResolvedValueOnce(Response.json({
    ...job, stage: 'Failed', error: 'Quota exceeded', sandbox: exists ? stopped : undefined,
  }))
  await submit()
  await tick()
  expect(w.get('[role=alert]').text()).toBe('Quota exceeded')
  expect(w.get<HTMLInputElement>('#ns-name').element.value).toBe('demo')
  expect(w.get<HTMLInputElement>('#ns-workspace').element.value.trim()).toBe('/work/project')
  expect(w.emitted('created')).toBeUndefined()
  expect(toasts.value).toEqual([])
  if (exists) {
    await w.findAll('button').find(b => b.text() === 'Open ' + stopped.name)!.trigger('click')
    expect(w.emitted('created')).toEqual([[stopped]])
  }
})

it('never retries rejected submissions or accepts another job ID from a poll', async () => {
  const { w, fetch, submit } = await dialog()
  fetch.mockResolvedValueOnce(Response.json({ message: 'Unavailable' }, { status: 503 }))
  await submit()
  await tick(10_000)
  expect(fetch).toHaveBeenCalledTimes(1)
  expect(w.get('[role=alert]').text()).toBe('Unavailable')
  fetch.mockResolvedValueOnce(accepted(job)).mockResolvedValueOnce(Response.json({ ...done, id: 'a'.repeat(32) }))
  await submit()
  await tick()
  expect(w.get('[role=alert]').text()).toContain('Invalid creation status')
  expect(w.emitted('created')).toBeUndefined()
})

it('explains an unconfigured host default before submit and allows a per-VM policy', async () => {
  const { w, fetch, submit, calls } = await dialog('remote')
  expect(w.text()).toContain('No default · network off')
  await w.get('#ns-policy').setValue('balanced')
  expect(w.find('.policy-hint').exists()).toBe(false)
  fetch.mockResolvedValueOnce(accepted(done))
  await submit()
  expect(calls()[0]).toEqual([remote, 'POST', { workspace: '/work/project', template: 'claude', policy: 'balanced' }])
})

it('checks the latest status after a lost POST response without resubmission or automatic navigation', async () => {
  const { w, fetch, submit, calls } = await dialog()
  fetch.mockRejectedValueOnce(Error('lost reply')).mockResolvedValueOnce(Response.json({ job: download }))
    .mockResolvedValueOnce(Response.json(done))
  await submit()
  expect(w.text()).toContain('Could not confirm submission')
  expect(w.text()).toContain('25%')
  await tick()
  expect(calls().map(call => call[1])).toEqual(['POST', 'GET', 'GET'])
  expect(w.emitted('created')).toBeUndefined()
  expect(w.text()).toContain('Open project-claude')
})

it('retains a hidden failed draft when the dialog reopens on the same page', async () => {
  const { w, fetch, submit } = await dialog()
  await w.get('#ns-name').setValue('draft')
  fetch.mockResolvedValueOnce(accepted(job))
    .mockResolvedValueOnce(Response.json({ ...job, stage: 'Failed', error: 'Host unavailable' }))
  await submit()
  await w.get('.actions button').trigger('click')
  await w.setProps({ open: false })
  await tick()
  await w.setProps({ open: true })
  expect(w.get('[role=alert]').text()).toBe('Host unavailable')
  expect(w.get<HTMLInputElement>('#ns-name').element.value).toBe('draft')
  expect(w.get<HTMLInputElement>('#ns-workspace').element.value.trim()).toBe('/work/project')
})

it('detaches navigation when the submitting view unmounts even if the dialog was open', async () => {
  const { w, fetch, submit } = await dialog()
  const { lastCreation } = await import('../src/composables/useSandboxCreation')
  fetch.mockResolvedValueOnce(accepted(download)).mockResolvedValueOnce(Response.json(done))
  await submit()
  w.unmount()
  await tick()
  expect(lastCreation.value?.sandbox).toEqual(running)
  expect(w.emitted('created')).toBeUndefined()
})
