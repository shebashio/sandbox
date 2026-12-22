import { effectScope, onScopeDispose, reactive, shallowRef, watch, type EffectScope } from 'vue'
import type { Cluster } from '../api/kubernetes'
import type { useClusters } from './useClusters'
import { useClusterWorkspace } from './useClusterWorkspace'

function workspace(cluster: Cluster, directory: ReturnType<typeof useClusters>) {
  return reactive(useClusterWorkspace(cluster, directory.refresh, () => !!directory.failure.value))
}
export type Workspace = ReturnType<typeof workspace>

// Preserve in-flight requests across directory refreshes. Revoking a role or
// changing principal disposes that workspace, including its timers and requests.
export function useClusterTargets(directory: ReturnType<typeof useClusters>) {
  const targets = shallowRef<Workspace[]>([])
  const active = new Map<string, { scope: EffectScope; target: Workspace }>()
  watch([directory.scope, directory.clusters], ([principal, clusters]) => {
    const keep = new Set<string>()
    targets.value = (clusters ?? []).map(cluster => {
      const key = JSON.stringify([principal, cluster.name, cluster.role])
      keep.add(key)
      let entry = active.get(key)
      if (!entry) {
        const scope = effectScope(true)
        entry = { scope, target: scope.run(() => workspace(cluster, directory))! }
        active.set(key, entry)
      }
      return entry.target
    })
    for (const [key, entry] of active) {
      if (keep.has(key)) continue
      entry.scope.stop()
      active.delete(key)
    }
  }, { immediate: true })
  onScopeDispose(() => active.forEach(entry => entry.scope.stop()))
  return targets
}
