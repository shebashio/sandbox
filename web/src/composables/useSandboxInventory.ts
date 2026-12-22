import { computed, inject, ref } from 'vue'
import { request } from '../api/client'
import type { ClusterSandbox, Lifecycle, Operation } from '../api/kubernetes'
import { hostPath, invalidTarget, remote, type Target } from '../api/target'
import type { Sandbox } from '../api/types'
import { useAction } from './useAction'
import { clusterDirectory, useClusters } from './useClusters'
import { useClusterTargets, type Workspace } from './useClusterTargets'
import { clusterSandbox } from './useClusterDetail'
import { clusterStatus } from './useClusterWorkspace'
import { useFleetInventory } from './useFleetInventory'
import { useMe } from './useMe'
import { useSandboxActions } from './useSandboxActions'
import { useStats } from './useStats'

export type InventoryRow = Sandbox & {
  key: string
  target: string
  label: string
  stateKey: string
} & (
  | { kind: 'current' }
  | { kind: 'ssh'; host: Target; href: string; id: string }
  | { kind: 'cluster'; workspaceApi: Workspace; guest: ClusterSandbox; id: string; operation?: Operation; progress: string }
)

export function useSandboxInventory() {
  const { me, standalone } = useMe()
  const controller = computed(() => !standalone.value && !remote && !invalidTarget && me.value?.mode === 'local')
  const fleet = useFleetInventory(controller)
  const directory = inject(clusterDirectory, null) ?? useClusters()
  const clusters = useClusterTargets(directory)
  const stats = standalone.value ? undefined : useStats()
  const local = standalone.value ? undefined : useSandboxActions()
  const ssh = useAction()
  const changing = ref<Record<string, string>>({})
  const currentLabel = computed(() => remote ? 'SSH · ' + remote.name : me.value?.mode === 'hosted' ? 'Hosted' : 'Local')
  const hosts = computed(() => fleet.hosts.value.filter(h => h.generation !== null))
  const combined = computed(() => standalone.value || !!hosts.value.length || !!clusters.value.length)
  const rows = computed(() => {
    const result: InventoryRow[] = []
    if (!standalone.value) {
      // Live stats carry the richer local record. Never append a second copy
      // from the fleet snapshot or resurrect guests removed from the stream.
      const current = stats?.loaded.value ? stats.sandboxes.value : fleet.hosts.value[0]?.sandboxes ?? []
      for (const s of current) {
        result.push({ ...s, kind: 'current', target: 'current', label: currentLabel.value,
          key: 'current:' + (s.id ?? s.name), stateKey: s.state ?? '' })
      }
      for (const { name, generation, base, sandboxes } of hosts.value) {
        if (!generation) continue
        for (const s of sandboxes) {
          result.push({ ...s, kind: 'ssh', target: base, label: 'SSH · ' + name, host: { name, generation },
            href: base + 'sandboxes/' + s.id, key: base + s.id, stateKey: s.state })
        }
      }
    }
    for (const workspaceApi of clusters.value) {
      const { cluster, inventory, operations } = workspaceApi
      if (!inventory) continue
      const target = 'kubernetes:' + cluster.name
      for (const guest of inventory.sandboxes) {
        const op = operations.find(o => o.sandboxId === guest.id)
        result.push({
          kind: 'cluster', target, key: target + ':' + guest.id, label: 'Kubernetes · ' + cluster.name,
          ...clusterSandbox(guest, inventory.template), id: guest.id, guest, workspaceApi, operation: op, progress: clusterStatus(guest, op),
          stateKey: 'STATE_' + guest.state.toUpperCase(),
        })
      }
    }
    return result
  })
  const loaded = computed(() => rows.value.length > 0 || (
    (standalone.value || stats?.loaded.value || !!fleet.updated.value)
    && (!controller.value || !!fleet.updated.value || !!fleet.failure.value)
    && (!directory.scope.value || !!directory.clusters.value || !!directory.failure.value)
    && clusters.value.every(c => c.inventory || c.failure)
  ))
  function pending(row: InventoryRow) {
    if (row.kind === 'current') return local?.busy.value[row.id ?? '']
    if (row.kind === 'ssh') return changing.value[row.key]
    return undefined
  }

  function lifecycle(row: InventoryRow): Lifecycle[] {
    if (row.kind === 'cluster') {
      return row.workspaceApi.operator ? row.workspaceApi.availableActions(row.guest).filter(a => a !== 'remove') : []
    }
    if (row.state === 'STATE_RUNNING' || row.state === 'STATE_STARTING') return ['stop']
    if (row.state === 'STATE_STOPPED' || row.state === 'STATE_CREATED' || row.state === 'STATE_ERROR') return ['start']
    return []
  }

  function disabled(row: InventoryRow) {
    if (row.kind === 'cluster') return row.workspaceApi.locked || !!row.workspaceApi.pending(row.id)
    return !!pending(row) || (row.kind === 'ssh' && !!fleet.failure.value)
  }

  async function change(row: InventoryRow, action: Lifecycle) {
    if (!lifecycle(row).includes(action) || disabled(row)) return
    if (row.kind === 'cluster') return row.workspaceApi.change(action, row.id)
    if (!local || standalone.value || (action !== 'start' && action !== 'stop')) return
    if (row.kind === 'current') return local[action](row)
    const method = action === 'start' ? 'Start' : 'Stop'
    changing.value[row.key] = action === 'start' ? 'starting' : 'stopping'
    try {
      await ssh.run(row.key, () => request('POST', hostPath(row.host) + '/rpc/Sandboxes/' + method, { sandbox: row.id }))
      await fleet.refresh(true)
    } finally {
      delete changing.value[row.key]
    }
  }
  return { standalone, currentLabel, hosts, fleet, directory, clusters, combined, stats, rows, loaded,
    pending, lifecycle, disabled, change, remove: local?.remove }
}
