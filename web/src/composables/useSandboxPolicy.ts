import { computed, ref, shallowRef, watch } from 'vue'
import { errorMessage, rpc } from '../api/client'
import { validCluster, validId } from '../api/kubernetes'
import { sessionEnded } from '../api/session'
import { invalidTarget, remote } from '../api/target'
import type { Policy, PolicyRule, Sandbox } from '../api/types'
import { clusterRuleTarget } from '../lib/network'
import type { ClusterDetail } from './useClusterDetail'

export const ruleHost = (rule: PolicyRule) => (rule.resource ?? '').replace(/:443$/, '')

// Accept only the two scopes exposed by the cluster RPC. A missing or malformed
// reply must not turn into an editable, apparently empty policy.
function validPolicy(policy: Policy, id: string) {
  if (policy?.builtin !== true || !['agent-https', 'deny-all'].includes(policy.name ?? '') || !Array.isArray(policy.rules)) return false
  const ids = new Set<string>()
  const keys = new Set<string>()
  for (const rule of policy.rules) {
    if (!rule?.id || !validId(rule.id) || ids.has(rule.id) || typeof rule.resource !== 'string') return false
    const host = ruleHost(rule)
    const key = rule.origin + '/' + host
    if (!clusterRuleTarget({ host }) || keys.has(key)) return false
    if (rule.origin === 'default') {
      if (rule.sandboxId || rule.policy !== 'agent-https' || rule.policy !== policy.name ||
          rule.decision !== 'DECISION_ALLOW' || rule.resource !== host + ':443') return false
    } else if (rule.origin !== 'added' || rule.sandboxId !== id || rule.resource !== host ||
        (rule.decision !== 'DECISION_ALLOW' && rule.decision !== 'DECISION_DENY')) return false
    ids.add(rule.id)
    keys.add(key)
  }
  return true
}

export function useSandboxPolicy(
  sandbox: () => Pick<Sandbox, 'id' | 'name' | 'policy'>,
  cluster: () => Pick<ClusterDetail, 'name' | 'box'> | undefined,
) {
  const policy = shallowRef<Policy>()
  const error = ref('')
  const loading = ref(false)
  const revision = ref(0)
  const refresh = () => { revision.value++ }
  // Pin the transport and guest at mount. An invalidated cluster target must
  // never produce an unscoped request to the local daemon.
  const initial = cluster()
  const query = initial ? { cluster: initial.name } : undefined
  const id = initial?.box.id

  function currentTarget() {
    const current = cluster()
    if (!query) return !current
    return !remote && !invalidTarget && validCluster(query.cluster) && current?.name === query.cluster &&
      !!id && validId(id) && current.box.id === id && sandbox().id === id
  }

  watch([() => sandbox().id ?? sandbox().name, () => sandbox().policy, () => cluster()?.name,
    () => cluster()?.box.id, sessionEnded, revision], async ([target], _, cleanup) => {
    policy.value = undefined
    error.value = ''
    loading.value = false
    if (sessionEnded.value) return
    if (!target || !currentTarget()) {
      error.value = 'Cannot verify the sandbox. Reopen the sandbox to view its rules.'
      return
    }
    const controller = new AbortController()
    cleanup(() => controller.abort())
    loading.value = true
    try {
      const response = await rpc<Policy>('Policies', 'Get', { sandbox: target }, { signal: controller.signal, query })
      if (controller.signal.aborted) return
      if (initial && !validPolicy(response, target)) throw new Error('Could not verify this sandbox’s network rules.')
      policy.value = response
    } catch (e) {
      if (!controller.signal.aborted) error.value = errorMessage(e)
    } finally {
      if (!controller.signal.aborted) loading.value = false
    }
  }, { immediate: true })

  const all = computed(() => policy.value?.rules ?? [])
  const inherited = computed(() => new Set(all.value.filter(r => r.origin === 'default').map(ruleHost)))
  const rules = computed(() => {
    if (!initial) return all.value
    // Overrides shadow a provider even when the two decisions agree.
    const own = all.value.filter(r => r.sandboxId)
    const overridden = new Set(own.map(ruleHost))
    return [...own, ...all.value.filter(r => !r.sandboxId && !overridden.has(ruleHost(r)))]
  })
  const denyCount = computed(() => rules.value.filter(r => r.decision === 'DECISION_DENY').length)
  const allowCount = computed(() => rules.value.length - denyCount.value)
  const ownCount = computed(() => rules.value.filter(r => r.sandboxId).length)
  return { policy, rules, inherited, allowCount, denyCount, ownCount, loading, error, refresh }
}
