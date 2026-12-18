import { computed, ref, shallowRef } from 'vue'
import { errorMessage, rpc } from '../api/client'
import type { ListPoliciesResponse, NamedPolicy } from '../api/types'
import { whenTenantReady } from './useMe'

const policies = shallowRef<NamedPolicy[]>([])
const loaded = ref(false)
const error = ref<string | null>(null)
let inflight: Promise<void> | null = null

export async function refreshPolicies(): Promise<void> {
  if (inflight) return inflight
  inflight = rpc<ListPoliciesResponse>('Policies', 'ListPolicies', {})
    .then((r) => {
      policies.value = r.policies ?? []
      error.value = null
    })
    .catch((e: unknown) => {
      error.value = errorMessage(e)
    })
    .finally(() => {
      loaded.value = true
      inflight = null
    })
  return inflight
}

let requested = false

/** Every named policy (built-ins first), shared app-wide; loaded on first use, once tenant calls can be made. */
export function usePolicies() {
  if (!requested) {
    requested = true
    whenTenantReady(() => {
      if (!loaded.value && !inflight) void refreshPolicies()
    })
  }
  return {
    policies,
    loaded,
    error,
    refresh: refreshPolicies,
    defaultPolicy: computed(() => policies.value.find((p) => p.default) ?? null),
    named: (name: string | undefined) => policies.value.find((p) => p.name === name) ?? null,
  }
}
