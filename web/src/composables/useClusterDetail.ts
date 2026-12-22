import { computed, onScopeDispose, reactive, ref, shallowRef, watch } from 'vue'
import { ApiError, errorMessage } from '../api/client'
import { agentTemplate, type ClusterEvent, type ClusterSandbox } from '../api/kubernetes'
import type { Sandbox } from '../api/types'
import type { Workspace } from './useClusterTargets'

export function clusterSandbox(box: ClusterSandbox, fallback: string): Sandbox {
  return {
    id: box.id, name: box.name, createdAtUnix: String(box.createdAt),
    template: box.template ?? fallback, policy: box.policy ?? 'deny-all', workspace: '/workspace',
    state: box.state === 'running' ? 'STATE_RUNNING' : box.state === 'stopped' ? 'STATE_STOPPED' : undefined,
  }
}

// Scoped to a single cluster, principal, role and immutable guest ID by the parent key.
export function useClusterDetail(
  workspace: Workspace, guest: () => ClusterSandbox, reauthorize: () => void, journalActive: () => boolean,
) {
  const box = computed(guest)
  const attached = ref(false)
  const executing = ref(false)
  const loadingEvents = ref(false)
  const eventError = ref('')
  const events = shallowRef<ClusterEvent[]>([])
  const lifetime = new AbortController()
  let timer: number | undefined
  let again = false

  async function refreshEvents() {
    window.clearTimeout(timer)
    if (!journalActive() || document.hidden || lifetime.signal.aborted) return
    if (loadingEvents.value) {
      again = true
      return
    }
    loadingEvents.value = true
    try {
      const records = await workspace.api.events(box.value.id, lifetime.signal)
      if (lifetime.signal.aborted) return
      events.value = records.sort((a, b) => b.at - a.at)
      eventError.value = ''
    } catch (e) {
      if (lifetime.signal.aborted) return
      eventError.value = errorMessage(e)
      if (e instanceof ApiError && [403, 404].includes(e.status)) reauthorize()
    } finally {
      loadingEvents.value = false
      if (journalActive() && !lifetime.signal.aborted && !document.hidden) {
        timer = window.setTimeout(refreshEvents, again ? 0 : eventError.value ? 15000 : 5000)
        again = false
      }
    }
  }
  watch([journalActive, () => box.value.state], refreshEvents, { immediate: true })
  document.addEventListener('visibilitychange', refreshEvents)
  onScopeDispose(() => {
    lifetime.abort()
    window.clearTimeout(timer)
    document.removeEventListener('visibilitychange', refreshEvents)
  })
  return reactive({
    api: workspace.api, name: workspace.cluster.name, operator: workspace.operator, box,
    disabled: computed(() => workspace.locked || !!workspace.pending(box.value.id)),
    live: computed(() => workspace.supportsLive(box.value)),
    agent: computed(() => agentTemplate(box.value.template)), attached, executing,
    events, loadingEvents, eventError, refreshEvents, reauthorize,
    setAttached(value: boolean) { attached.value = value },
    setExecuting(value: boolean) { executing.value = value },
  })
}
export type ClusterDetail = ReturnType<typeof useClusterDetail>
