import { mount } from '@vue/test-utils'
import { afterEach, describe, expect, it } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'
import type { Me } from '../src/api/types'
import AppSidebar from '../src/components/AppSidebar.vue'
import { resetMe } from '../src/composables/useMe'

async function mountSidebar(me: Me) {
  resetMe(me)
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/:p(.*)*', component: { render: () => null } }],
  })
  await router.push('/')
  await router.isReady()
  return mount(AppSidebar, { props: { open: false }, global: { plugins: [router] } })
}

const labels = (w: Awaited<ReturnType<typeof mountSidebar>>) => w.findAll('.nav-link').map((a) => a.text())

describe('AppSidebar', () => {
  afterEach(() => resetMe())

  it('shows Admin to a hosted admin', async () => {
    const w = await mountSidebar({ mode: 'hosted', email: 'ops@example.com', admin: true, tenant: 't1' })
    expect(labels(w)).toContain('Admin')
    expect(w.find('a[href="/admin"]').exists()).toBe(true)
  })

  it('shows Admin to an admin without a tenant', async () => {
    const w = await mountSidebar({ mode: 'hosted', email: 'ops@example.com', admin: true })
    expect(labels(w)).toContain('Admin')
  })

  it('hides Admin from everyone else', async () => {
    for (const me of [
      { mode: 'hosted', email: 'pat@example.com', tenant: 't3' },
      { mode: 'hosted', email: 'pat@example.com', tenant: 't3', admin: false },
      { mode: 'local', admin: false },
    ] satisfies Me[]) {
      const w = await mountSidebar(me)
      expect(labels(w)).not.toContain('Admin')
      expect(labels(w)).toContain('Sandboxes')
      w.unmount()
    }
  })
})
