import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { resetSessionState } from '../src/api/session'
import SecretsView from '../src/views/SecretsView.vue'

const SECRET = 'sk-ant-TOPSECRET-value-123'

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
}

const LIST = {
  secrets: [
    { service: 'anthropic', hosts: ['api.anthropic.com'], env: ['ANTHROPIC_API_KEY'] },
    {
      sandboxId: 'abc',
      sandboxName: 'web-claude',
      service: 'custom:ACME_TOKEN',
      custom: true,
      hosts: ['api.acme.dev'],
      env: ['ACME_TOKEN'],
      defaultHeaders: true,
      placeholder: 'sbx-placeholder-acme',
    },
  ],
  services: [
    { name: 'anthropic', hosts: ['api.anthropic.com'], env: ['ANTHROPIC_API_KEY'] },
    { name: 'github', hosts: ['github.com', 'api.github.com'], env: ['GH_TOKEN'] },
  ],
}

describe('SecretsView', () => {
  const fetchMock = vi.fn<typeof fetch>()
  const calls: { url: string; body: Record<string, unknown> }[] = []

  beforeEach(() => {
    resetSessionState()
    calls.length = 0
    fetchMock.mockReset()
    fetchMock.mockImplementation(async (input, init) => {
      const url = String(input)
      calls.push({ url, body: init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : {} })
      if (url.endsWith('/Secrets/List')) return json(LIST)
      if (url.endsWith('/Secrets/Set')) return json({})
      if (url.endsWith('/Secrets/SetCustom')) return json({ name: 'custom:X', blocked: [] })
      return json({})
    })
    vi.stubGlobal('fetch', fetchMock)
  })
  afterEach(() => vi.unstubAllGlobals())

  it('lists secrets with masked values only', async () => {
    const w = mount(SecretsView, { attachTo: document.body })
    await flushPromises()
    const text = w.text()
    expect(text).toContain('anthropic')
    expect(text).toContain('custom:ACME_TOKEN')
    expect(text).toContain('global (all sandboxes)')
    expect(w.findAll('.mask').map((m) => m.text())).toEqual(['••••••', '••••••'])
    w.unmount()
  })

  it('sends the value once, clears the password input, and never renders it', async () => {
    const w = mount(SecretsView, { attachTo: document.body })
    await flushPromises()
    await w.find('button.btn-accent').trigger('click')
    await flushPromises()

    const input = w.find<HTMLInputElement>('input#sec-value')
    expect(input.attributes('type')).toBe('password')
    input.element.value = SECRET
    await w.find('form#secret-form').trigger('submit')
    // Cleared at once, before the reply arrives.
    expect(input.element.value).toBe('')
    await flushPromises()

    const set = calls.find((c) => c.url.endsWith('/Secrets/Set'))
    expect(set?.body).toEqual({ service: 'anthropic', value: SECRET })
    expect(w.html()).not.toContain(SECRET)
    expect(document.body.innerHTML).not.toContain(SECRET)
    // The value is not in any component state either.
    expect(JSON.stringify(w.vm.$data)).not.toContain(SECRET)
    w.unmount()
  })

  it('clears the typed value when the dialog is cancelled', async () => {
    const w = mount(SecretsView, { attachTo: document.body })
    await flushPromises()
    await w.find('button.btn-accent').trigger('click')
    await flushPromises()
    const input = w.find<HTMLInputElement>('input#sec-value')
    input.element.value = SECRET
    const cancel = w.findAll('button').find((b) => b.text() === 'Cancel')
    await cancel!.trigger('click')
    expect(input.element.value).toBe('')
    expect(calls.some((c) => c.url.includes('/Secrets/Set'))).toBe(false)
    w.unmount()
  })

  it('stores a custom secret with its env, hosts and headers', async () => {
    const w = mount(SecretsView, { attachTo: document.body })
    await flushPromises()
    await w.find('button.btn-accent').trigger('click')
    await flushPromises()
    const custom = w.findAll('button[role=radio]').find((b) => b.text() === 'Custom')
    await custom!.trigger('click')
    await w.find('input#sec-env').setValue('ACME_TOKEN')
    await w.find('input#sec-hosts').setValue('api.acme.dev, *.acme.dev')
    await w.find('input#sec-headers').setValue('Authorization')
    const input = w.find<HTMLInputElement>('input#sec-value')
    input.element.value = SECRET
    await w.find('form#secret-form').trigger('submit')
    expect(input.element.value).toBe('')
    await flushPromises()
    const set = calls.find((c) => c.url.endsWith('/Secrets/SetCustom'))
    expect(set?.body).toEqual({ env: 'ACME_TOKEN', hosts: ['api.acme.dev', '*.acme.dev'], headers: ['Authorization'], value: SECRET })
    expect(document.body.innerHTML).not.toContain(SECRET)
    w.unmount()
  })
})
