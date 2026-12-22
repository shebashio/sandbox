import { computed, ref, shallowRef, watch, type InjectionKey } from 'vue'
import { ApiError, errorMessage } from '../api/client'
import { discoverClusters, type Cluster } from '../api/kubernetes'
import { sessionEnded } from '../api/session'
import { invalidTarget, remote } from '../api/target'
import { useMe } from './useMe'

export const clusterDirectory: InjectionKey<ReturnType<typeof useClusters>> = Symbol('clusters')

// Provided once by the controller shell to the inventory and cluster views.
export function useClusters() {
  const { me, suspended, noTenant } = useMe()
  const scope = computed(() => {
    const user = me.value
    if (!user?.mode || suspended.value || noTenant.value || sessionEnded.value || remote || invalidTarget) return
    return JSON.stringify([user.mode, user.tenant, user.email, user.standalone])
  })
  const clusters = shallowRef<Cluster[]>()
  const failure = ref('')
  const loading = ref(false)
  let active: AbortController | undefined
  async function refresh() {
    if (!scope.value || active) return
    const controller = new AbortController()
    active = controller
    loading.value = true
    try {
      const list = await discoverClusters(controller.signal)
      if (controller.signal.aborted) return
      clusters.value = list
      failure.value = ''
    } catch (e) {
      if (controller.signal.aborted) return
      if (e instanceof ApiError && [401, 403, 404].includes(e.status)) clusters.value = undefined
      failure.value = errorMessage(e)
    } finally {
      if (active === controller) {
        loading.value = false
        active = undefined
      }
    }
  }
  watch(scope, (key, _, cleanup) => {
    if (!key) return
    void refresh()
    const visible = () => { if (!document.hidden) void refresh() }
    const timer = window.setInterval(visible, 60_000)
    window.addEventListener('online', visible)
    document.addEventListener('visibilitychange', visible)
    cleanup(() => {
      window.clearInterval(timer)
      window.removeEventListener('online', visible)
      document.removeEventListener('visibilitychange', visible)
      active?.abort()
      active = undefined
      clusters.value = undefined
      failure.value = ''
      loading.value = false
    })
  }, { immediate: true })
  return { scope, clusters, failure, loading, refresh }
}
