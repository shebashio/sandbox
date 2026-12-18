import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'

declare module 'vue-router' {
  interface RouteMeta {
    title?: string
    /** Served by the signed-in person's tenant: an admin without one sees a note instead. */
    tenant?: boolean
  }
}

export const routes: RouteRecordRaw[] = [
  { path: '/', name: 'sandboxes', component: () => import('./views/SandboxesView.vue'), meta: { title: 'Sandboxes', tenant: true } },
  {
    path: '/sandboxes/:name/:tab?',
    name: 'sandbox',
    component: () => import('./views/SandboxDetailView.vue'),
    props: true,
    meta: { title: 'Sandbox', tenant: true },
  },
  { path: '/network', name: 'network', component: () => import('./views/NetworkView.vue'), meta: { title: 'Network', tenant: true } },
  { path: '/activity', name: 'activity', component: () => import('./views/ActivityView.vue'), meta: { title: 'Activity', tenant: true } },
  { path: '/policies', name: 'policies', component: () => import('./views/PoliciesView.vue'), meta: { title: 'Policies', tenant: true } },
  {
    path: '/policies/:name',
    name: 'policy',
    component: () => import('./views/PolicyDetailView.vue'),
    props: true,
    meta: { title: 'Policy', tenant: true },
  },
  { path: '/secrets', name: 'secrets', component: () => import('./views/SecretsView.vue'), meta: { title: 'Secrets', tenant: true } },
  { path: '/system', name: 'system', component: () => import('./views/SystemView.vue'), meta: { title: 'System', tenant: true } },
  { path: '/admin', name: 'admin', component: () => import('./views/AdminView.vue'), meta: { title: 'Admin' } },
  { path: '/:pathMatch(.*)*', name: 'not-found', component: () => import('./views/NotFoundView.vue'), meta: { title: 'Not found' } },
]

export function makeRouter() {
  const router = createRouter({
    history: createWebHistory(),
    routes,
    scrollBehavior: () => ({ top: 0 }),
  })
  router.afterEach((to) => {
    const t = typeof to.meta.title === 'string' ? to.meta.title : ''
    const name = typeof to.params.name === 'string' ? to.params.name : ''
    document.title = `${name || t} · Sandbox`
  })
  return router
}
