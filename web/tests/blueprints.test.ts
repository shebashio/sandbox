import { flushPromises, mount } from '@vue/test-utils'
import { expect, it, vi } from 'vitest'
import { parseBlueprint } from '../src/api/blueprints'
import NewSandboxDialog from '../src/components/NewSandboxDialog.vue'

vi.mock('../src/composables/useMe', () => ({ useMe: () => ({ hosted: false }) }))
vi.mock('../src/composables/usePolicies', () => ({ usePolicies: () => ({ policies: [] }) }))

const settings = { name: 'dev', template: 'base', cpus: 4, memoryMib: 4096, gitClone: true, idleStop: '1h', policy: 'balanced' }

it('rejects extra fields, unsafe names and invalid limits on import', () => {
  for (const bad of [{ workspace: '/tmp' }, { secrets: [] }, { repository: 'url' }, { name: '../foo' },
    { cpus: 65 }, { memoryMib: -1 }, { idleStop: '59s' }, { idleStop: '1m2h' }, { template: 'unknown' }]) {
    expect(() => parseBlueprint(JSON.stringify({ ...settings, ...bad }))).toThrow()
  }
  expect(parseBlueprint(JSON.stringify(settings))).toEqual(settings)
})

it('requires a fresh workspace and sends only reusable fields to storage', async () => {
  const fetch = vi.fn(async (url: string, init: RequestInit) => {
    if (init.method === 'GET') return Response.json([settings])
    if (url.endsWith('/creations')) return Response.json({
      id: 'a'.repeat(32), startedAtMs: Date.now(), template: 'base', stage: 'Done', cloneQueued: false,
      downloadedBytes: 0, totalBytes: 0,
      sandbox: { id: '123456abcdef', name: 'fresh', state: 'STATE_RUNNING', reused: false },
    }, { status: 202 })
    return Response.json(settings)
  })
  vi.stubGlobal('fetch', fetch)
  const w = mount(NewSandboxDialog, {
    props: { open: true },
    global: { stubs: { Dialog: { template: '<div><slot /></div>' } } },
  })
  try {
    await flushPromises()
    await w.get('#ns-workspace').setValue('/old')
    await w.get('#ns-name').setValue('old')
    await w.get('[aria-label="Apply blueprint"]').setValue('dev')
    await w.get('form').trigger('submit')
    expect(w.text()).toContain('Required:')
    expect(fetch).toHaveBeenCalledTimes(1)
    await w.get('#ns-workspace').setValue('/new')
    await w.get('#ns-name').setValue('fresh')
    await w.get('#bp-name').setValue('copy')
    await w.findAll('button').find(b => b.text() === 'Save blueprint')!.trigger('click')
    await flushPromises()
    expect(JSON.parse(String(fetch.mock.calls[1]?.[1].body))).toEqual({ ...settings, name: 'copy' })
    await w.get('form').trigger('submit')
    await flushPromises()
    const create = fetch.mock.calls.find(([url]) => url.endsWith('/creations'))
    expect(JSON.parse(String(create?.[1].body))).toEqual({
      ...settings, workspace: '/new', name: 'fresh', memoryMib: '4096',
    })
    expect(w.emitted('created')).toEqual([[{ id: '123456abcdef', name: 'fresh', state: 'STATE_RUNNING', reused: false }]])
  } finally {
    w.unmount()
    vi.unstubAllGlobals()
  }
})
