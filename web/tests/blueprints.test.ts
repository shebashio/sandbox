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
  const fetch = vi.fn(async (_url: string, init: RequestInit) => new Response(JSON.stringify(
    init.method === 'GET' ? [settings] : settings,
  )))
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
    expect(JSON.parse(String(fetch.mock.calls[2]?.[1].body))).toEqual({
      ...settings, workspace: '/new', name: 'fresh', memoryMib: '4096',
    })
  } finally {
    w.unmount()
    vi.unstubAllGlobals()
  }
})
