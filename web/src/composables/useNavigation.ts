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
}
const NAV: readonly NavItem[] = [
  { to: '/', label: 'Sandboxes', group: 'Workspace', icon: 'sandboxes', also: '/sandboxes/' },
  { to: '/inventory', label: 'Fleet', icon: 'layers', local: true },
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
  const { mode, admin, me } = useMe()
  return computed(() => {
    if (mode.value === 'local') return NAV.filter(n =>
      !unavailable(n.to) && (!['/hosts', '/inventory'].includes(n.to) || me.value?.mode === 'local'))
    const links = NAV.filter((n) => !n.local)
    if (admin.value) links.push(ADMIN)
    return links
  })
}
