import { remote, fleetBase } from './api/target'
import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router'

declare module 'vue-router' {
  interface RouteMeta {
    title?: string
    /** Served by the signed-in person's tenant: an admin without one sees a note instead. */
    tenant?: boolean
    local?: boolean
  }
}

export const routes: RouteRecordRaw[] = [
  { path: '/', name: 'sandboxes', component: () => import('./views/SandboxesView.vue'), meta: { title: 'Sandboxes', tenant: true } },
  // /fleet/ is reserved for generation-pinned remote documents.
  { path: '/inventory', name: 'fleet', component: () => import('./views/FleetView.vue'), meta: { title: 'Fleet', local: true } },
  { path: '/kubernetes', name: 'kubernetes', component: () => import('./views/KubernetesView.vue'), meta: { title: 'Kubernetes', tenant: true } },
  {
    path: '/sandboxes/:name/:tab?',
    name: 'sandbox',
    component: () => import('./views/TargetView.vue'),
    meta: { title: 'Sandbox', tenant: true },
  },
  { path: '/resources', name: 'resources', component: () => import('./views/ResourcesView.vue'), meta: { title: 'Resources', tenant: true } },
  { path: '/blueprints', name: 'blueprints', component: () => import('./views/BlueprintsView.vue'), meta: { title: 'Blueprints', tenant: true, local: true } },
  { path: '/hosts', name: 'hosts', component: () => import('./views/HostsView.vue'), meta: { title: 'Hosts', local: true } },
  { path: '/hooks', name: 'hooks', component: () => import('./views/HooksView.vue'), meta: { title: 'Webhooks', tenant: true, local: true } },
  { path: '/audit', name: 'audit', component: () => import('./views/AuditView.vue'), meta: { title: 'Audit log', tenant: true, local: true } },
  { path: '/api', name: 'api', component: () => import('./views/ExplorerView.vue'), meta: { title: 'API explorer', tenant: true } },
  { path: '/network', name: 'network', component: () => import('./views/TargetView.vue'), meta: { title: 'Network', tenant: true } },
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
    history: createWebHistory(remote ? fleetBase(remote) : '/'),
    routes,
    scrollBehavior: () => ({ top: 0 }),
  })
  router.afterEach((to) => {
    const t = typeof to.meta.title === 'string' ? to.meta.title : ''
    const name = typeof to.params.name === 'string' ? to.params.name : ''
    document.title = `${name || t} · ${remote ? remote.name + ' · ' : ''}Sandbox`
  })
  return router
}
