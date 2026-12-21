import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { afterEach, expect, it, vi } from 'vitest'
import HostsView from '../src/views/HostsView.vue'
import { registry } from '../src/api/hosts'

const path = '/api/v1/hosts'
const host = { name: 'lab', profile: 'managed-lab', generation: 'ac'.repeat(16) }
const key = { algorithm: 'ssh-ed25519', fingerprint: 'SHA256:' + 'A'.repeat(43) }
const login = { name: host.name, address: 'lab.example.org', port: 22, user: 'dev', fingerprint: key.fingerprint }
const linux = { os: 'Linux', kernel: '6.12', arch: 'x86_64', virtualization: true, daemon: 'missing', canInstall: true }
const connected = { host, version: '1.2.3', driver: 'kvm' }

enableAutoUnmount(afterEach)
afterEach(() => {
  registry.value = undefined
  vi.unstubAllGlobals()
})

async function wizard(keys = Response.json({ identities: ['id_lab'] })) {
  const fetch = vi.fn<typeof window.fetch>()
    .mockResolvedValueOnce(Response.json({ hosts: [], profiles: [] }))
    .mockResolvedValueOnce(keys)
  vi.stubGlobal('fetch', fetch)
  const page = mount(HostsView)
  await flushPromises()
  const add = page.get('.btn-primary')
  expect(add.text()).toBe('Add host')
  expect(page.get('details').attributes('open')).toBeUndefined()
  await add.trigger('click')
  await flushPromises()
  const dialog = page.get('dialog')
  await dialog.get('#host-name').setValue(host.name)
  await dialog.get('#host-address').setValue(login.address)
  await dialog.get('#host-user').setValue(login.user)
  const submit = async () => {
    await dialog.get('form').trigger('submit')
    await flushPromises()
  }
  const scan = async () => {
    fetch.mockResolvedValueOnce(Response.json(key))
    await submit()
    expect(dialog.get('code').text()).toBe(key.fingerprint)
  }
  const inspect = async (report: object) => {
    await scan()
    await dialog.get('#host-expected').setValue(key.fingerprint)
    fetch.mockResolvedValueOnce(Response.json(report))
    await submit()
  }
  const calls = () => fetch.mock.calls.map(([url, init]) =>
    [url, init?.method, init?.body && JSON.parse(String(init.body))])
  const open = async () => {
    const assign = vi.fn()
    vi.stubGlobal('window', { Event: window.Event, location: { assign } })
    fetch.mockResolvedValueOnce(Response.json(connected))
    await submit()
    expect(assign).toHaveBeenCalledExactlyOnceWith('/fleet/lab/' + host.generation + '/')
    expect(page.find('dialog').exists()).toBe(false)
    expect(registry.value?.hosts).toEqual([host])
  }
  return { page, dialog, fetch, submit, scan, inspect, calls, open }
}

it('scans only the endpoint and requires an independent, case-sensitive full fingerprint before login', async () => {
  const { dialog, submit, scan, calls, fetch } = await wizard()
  await scan()
  expect(calls().slice(1)).toEqual([
    [path + '/identities', 'GET', undefined],
    [path + '/scan', 'POST', { address: login.address, port: 22 }],
  ])
  expect(dialog.text()).toContain(key.algorithm)
  expect(dialog.find('input[type=password]').exists()).toBe(false)
  for (const value of ['', key.fingerprint.slice(0, -1), key.fingerprint.replace('A'.repeat(43), 'a'.repeat(43))]) {
    await dialog.get('#host-expected').setValue(value)
    expect(dialog.get('[type=submit]').attributes('disabled')).toBeDefined()
    await submit()
  }
  expect(dialog.text()).toContain('do not match')
  expect(fetch).toHaveBeenCalledTimes(3)
  await dialog.get('#host-expected').setValue(key.fingerprint)
  await dialog.get('.controls button').trigger('click')
  await dialog.get('#host-address').setValue('new.example.org')
  await scan()
  expect(dialog.get<HTMLInputElement>('#host-expected').element.value).toBe('')
  expect(dialog.get('[type=submit]').attributes('disabled')).toBeDefined()
})

it('omits identity for the agent and opens an existing Mac daemon without installing', async () => {
  const { dialog, inspect, open, calls } = await wizard()
  await inspect({ ...linux, os: 'macOS', arch: 'arm64', kernel: '24.1', daemon: 'running', canInstall: false })
  expect(dialog.text()).toContain('macOS · arm64')
  expect(dialog.text()).toContain('24.1')
  expect(dialog.text()).toContain('Available')
  expect(dialog.find('[type=checkbox]').exists()).toBe(false)
  await open()
  expect(calls().slice(-2)).toEqual([
    [path + '/inspect', 'POST', login],
    [path + '/connect', 'POST', { ...login, install: false }],
  ])
})

it.each([
  ['missing', 'x86_64', 'Install and start'],
  ['missing', 'arm64', 'Install and start'],
  ['stopped', 'aarch64', 'Start'],
])('requires consent for a %s daemon and pins the selected controller key through connect', async (daemon, arch, action) => {
  const { dialog, submit, calls, inspect, open } = await wizard()
  expect(dialog.findAll('option').map(o => o.text())).toEqual(['SSH agent', 'id_lab'])
  await dialog.get('#host-identity').setValue('id_lab')
  await dialog.get('#host-port').setValue('2222')
  await inspect({ ...linux, daemon, arch, os: arch === 'arm64' ? 'macOS' : 'Linux' })
  if (arch === 'arm64') expect(dialog.get('.check').text()).toContain('LaunchAgent')
  expect(dialog.get('.check').text()).toContain(action + ' sbxd')
  await submit()
  expect(calls()).toHaveLength(4)
  await dialog.get('[type=checkbox]').setValue(true)
  await open()
  const pinned = { ...login, port: 2222, identity: 'id_lab' }
  expect(calls().slice(-3)).toEqual([
    [path + '/scan', 'POST', { address: login.address, port: 2222 }],
    [path + '/inspect', 'POST', pinned],
    [path + '/connect', 'POST', { ...pinned, install: true }],
  ])
})

it('reports unsupported targets and never offers setup without controller support', async () => {
  const { dialog, submit, inspect, fetch } = await wizard()
  await inspect({ ...linux, canInstall: false, virtualization: false, issue: 'No user systemd session' })
  expect(dialog.text()).toContain('Unavailable')
  expect(dialog.text()).toContain('No user systemd session')
  expect(dialog.find('[type=checkbox]').exists()).toBe(false)
  await submit()
  expect(fetch).toHaveBeenCalledTimes(4)
})

it('rejects invalid input and path entries, keeps the agent available, and fails closed on a malformed key', async () => {
  const { dialog, submit, fetch } = await wizard(Response.json({ identities: ['../bad'] }))
  expect(dialog.get('[role=alert]').text()).toContain('Could not list controller keys')
  expect(dialog.findAll('option').map(o => o.text())).toEqual(['SSH agent'])
  for (const [id, bad, good] of [
    ['name', 'local', 'lab'], ['address', 'ssh://bad', login.address], ['address', 'host:22', login.address],
    ['address', 'bad..host', login.address], ['user', '-bad', login.user],
    ['port', '0', '22'], ['port', '65536', '22'], ['port', '1.5', '22'],
  ] as const) {
    await dialog.get('#host-' + id).setValue(bad)
    await submit()
    await dialog.get('#host-' + id).setValue(good)
  }
  expect(fetch).toHaveBeenCalledTimes(2)
  fetch.mockResolvedValueOnce(Response.json({ ...key, fingerprint: 'MD5:invalid' }))
  await submit()
  expect(dialog.text()).toContain('valid SHA256')
  expect(dialog.find('#host-expected').exists()).toBe(false)
})

it('aborts a pending scan on close and never reuses its result when reopened', async () => {
  const { dialog, page, submit, fetch } = await wizard()
  let finish!: (response: Response) => void
  fetch.mockReturnValueOnce(new Promise(resolve => { finish = resolve }))
  await dialog.get('#host-address').setValue('2001:db8::1')
  await submit()
  expect(dialog.get('[type=submit]').text()).toBe('Scanning…')
  const signal = fetch.mock.calls.at(-1)?.[1]?.signal
  await dialog.trigger('cancel')
  expect(signal?.aborted).toBe(true)
  fetch.mockResolvedValueOnce(Response.json({ identities: [] }))
  await page.get('.btn-primary').trigger('click')
  finish(Response.json(key))
  await flushPromises()
  expect(page.get<HTMLInputElement>('#host-address').element.value).toBe('')
  expect(page.find('#host-expected').exists()).toBe(false)
})

it('keeps malformed inspection results out of setup and resets consent on reinspection', async () => {
  const { dialog, submit, inspect, fetch } = await wizard()
  await inspect({ ...linux, canInstall: 'false' })
  expect(dialog.get('[role=alert]').text()).toContain('Invalid host inspection')
  expect(dialog.find('[type=checkbox]').exists()).toBe(false)
  fetch.mockResolvedValueOnce(Response.json(linux))
  await submit()
  await dialog.get('[type=checkbox]').setValue(true)
  await dialog.get('.controls button').trigger('click')
  fetch.mockResolvedValueOnce(Response.json({ ...linux, daemon: 'stopped' }))
  await submit()
  expect(dialog.get<HTMLInputElement>('[type=checkbox]').element.checked).toBe(false)
  expect(dialog.get('[type=submit]').attributes('disabled')).toBeDefined()
})

it('prevents a second connect, requires fresh consent on failure, and refuses unexpected registrations', async () => {
  const { dialog, submit, inspect, fetch } = await wizard()
  await inspect(linux)
  await dialog.get('[type=checkbox]').setValue(true)
  let finish!: (response: Response) => void
  fetch.mockReturnValueOnce(new Promise(resolve => { finish = resolve }))
  await submit()
  expect(dialog.get('[type=submit]').text()).toContain('Connecting')
  await submit()
  await dialog.trigger('cancel')
  expect(fetch).toHaveBeenCalledTimes(5)
  finish(Response.json({ message: 'Probe failed' }, { status: 503 }))
  await flushPromises()
  expect(dialog.get('[role=alert]').text()).toContain('Probe failed')
  expect(dialog.get<HTMLInputElement>('[type=checkbox]').element.checked).toBe(false)
  await submit()
  expect(fetch).toHaveBeenCalledTimes(5)
  await dialog.get('[type=checkbox]').setValue(true)
  fetch.mockResolvedValueOnce(Response.json({ ...connected, host: { ...host, name: 'different' } }))
  await submit()
  expect(dialog.get('[role=alert]').text()).toContain('verify the registration')
  expect(registry.value?.hosts).toEqual([])
})

it('imports a literal SSH alias for review without initiating an SSH scan or changing the key', async () => {
  const { dialog, fetch, calls, scan } = await wizard()
  await dialog.get('#host-address').setValue('lab')
  await dialog.get('#host-identity').setValue('id_lab')
  fetch.mockResolvedValueOnce(Response.json({ address: 'server.example', port: 2222, user: 'alice' }))
  await dialog.get('.alias button').trigger('click')
  await flushPromises()
  expect(calls().slice(2)).toEqual([[path + '/lookup', 'POST', { alias: 'lab' }]])
  expect(dialog.get<HTMLInputElement>('#host-user').element.value).toBe('alice')
  expect(dialog.get<HTMLSelectElement>('#host-identity').element.value).toBe('id_lab')
  expect(dialog.text()).toContain('Imported lab')
  await scan()
  expect(calls().at(-1)).toEqual([path + '/scan', 'POST', { address: 'server.example', port: 2222 }])
})
