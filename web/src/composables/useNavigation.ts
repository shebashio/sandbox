import { unavailable } from '../api/target'
import { computed } from 'vue'
import type { IconName } from '../components/icons'
import { useMe } from './useMe'

export interface NavItem {
  to: string
  label: string
  icon: IconName
  group?: string
  also?: string
  local?: boolean
  view?: ClusterView
}
const views = {
  workspace: { label: 'Kubernetes', icon: 'cluster', subtitle: 'Manage sandbox lifecycles and open a terminal.' },
  operations: { label: 'Operations', icon: 'layers', subtitle: 'Track recent lifecycle requests across this cluster.' },
  activity: { label: 'Activity', icon: 'activity', subtitle: 'Select a sandbox to review lifecycle, command and terminal events.' },
} as const
export type ClusterView = keyof typeof views
export function clusterView(query: unknown): ClusterView {
  return typeof query === 'string' && Object.hasOwn(views, query) ? query as ClusterView : 'workspace'
}
export const clusterViews = views
const clusterNav: NavItem[] = [
  { to: '/', label: 'Sandboxes', group: 'Workspace', icon: 'sandboxes', also: '/sandboxes/' },
  { to: '/kubernetes', view: 'workspace', ...views.workspace },
  { to: '/kubernetes', view: 'operations', ...views.operations },
  { to: '/network', label: 'Network', icon: 'network', group: 'Monitoring' },
  { to: '/kubernetes', view: 'activity', ...views.activity },
]

export function clusterSandboxLocation(cluster: string, id: string, tab = '') {
  return { name: 'sandbox', params: { name: id, tab: tab === 'overview' ? '' : tab }, query: { cluster } }
}

const NAV: readonly NavItem[] = [
  { to: '/', label: 'Sandboxes', group: 'Workspace', icon: 'sandboxes', also: '/sandboxes/' },
  { to: '/blueprints', label: 'Blueprints', icon: 'blueprints', local: true },
  { to: '/resources', label: 'Resources', icon: 'resources' },
  { to: '/network', label: 'Network', icon: 'network' },
  { to: '/activity', label: 'Activity', icon: 'activity' },
  { to: '/policies', label: 'Policies', group: 'Security', icon: 'policies' },
  { to: '/secrets', label: 'Secrets', icon: 'secrets' },
  { to: '/audit', label: 'Audit log', icon: 'audit', local: true },
  { to: '/api', label: 'API explorer', icon: 'api', group: 'Management' },
  { to: '/hosts', label: 'Hosts', icon: 'tenants', local: true },
  { to: '/hooks', label: 'Webhooks', icon: 'hooks', local: true },
  { to: '/system', label: 'System', icon: 'system' },
]
const ADMIN: NavItem = { to: '/admin', label: 'Admin', icon: 'tenants' }

export function useNavigation() {
  const { mode, admin, me, standalone } = useMe()
  return computed(() => {
    if (standalone.value) return clusterNav
    const links = NAV.filter(n => {
      if (unavailable(n.to) || (n.local && mode.value !== 'local')) return false
      return n.to !== '/hosts' || me.value?.mode === 'local'
    })
    if (mode.value === 'hosted' && admin.value) links.push(ADMIN)
    return links
  })
}
