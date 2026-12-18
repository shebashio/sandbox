import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'

export const routes: RouteRecordRaw[] = [
  { path: '/', name: 'sandboxes', component: () => import('./views/SandboxesView.vue'), meta: { title: 'Sandboxes' } },
  {
    path: '/sandboxes/:name/:tab?',
    name: 'sandbox',
    component: () => import('./views/SandboxDetailView.vue'),
    props: true,
    meta: { title: 'Sandbox' },
  },
  { path: '/network', name: 'network', component: () => import('./views/NetworkView.vue'), meta: { title: 'Network' } },
  { path: '/activity', name: 'activity', component: () => import('./views/ActivityView.vue'), meta: { title: 'Activity' } },
  { path: '/policies', name: 'policies', component: () => import('./views/PoliciesView.vue'), meta: { title: 'Policies' } },
  {
    path: '/policies/:name',
    name: 'policy',
    component: () => import('./views/PolicyDetailView.vue'),
    props: true,
    meta: { title: 'Policy' },
  },
  { path: '/secrets', name: 'secrets', component: () => import('./views/SecretsView.vue'), meta: { title: 'Secrets' } },
  { path: '/system', name: 'system', component: () => import('./views/SystemView.vue'), meta: { title: 'System' } },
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
