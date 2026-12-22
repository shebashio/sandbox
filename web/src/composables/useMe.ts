import { computed, effectScope, ref, watch } from 'vue'
import { ApiError, getMe } from '../api/client'
import { arrivedWithToken, markSessionEnded } from '../api/session'
import type { Me, Mode } from '../api/types'

const me = ref<Me | null>(null)
const error = ref<string | null>(null)
let loading: Promise<void> | null = null

function guessMode(): Mode {
  const h = window.location.hostname
  return arrivedWithToken() || h === '127.0.0.1' || h === 'localhost' || h === '[::1]' ? 'local' : 'hosted'
}

function load(): Promise<void> {
  return getMe()
    .then((m) => {
      me.value = m
      error.value = null
    })
    .catch((e: unknown) => {
      // A GET carries no CSRF check, so a 403 here means this identity
      // is signed in but not provisioned (hosted): nothing else will work.
      if (e instanceof ApiError && e.status === 403) markSessionEnded()
      error.value = e instanceof Error ? e.message : String(e)
    })
}

/** Asks `/me` again (e.g. whether a suspended tenant was resumed). */
export function refreshMe(): Promise<void> {
  loading = load()
  return loading
}

/** Tests only: sets who is signed in without calling the server (null: not loaded). */
export function resetMe(m: Me | null = null): void {
  me.value = m
  error.value = null
  loading = m ? Promise.resolve() : null
}

const ready = computed(() => me.value !== null || error.value !== null)
/** Hosted, signed in, and no tenant of one's own (an admin): only the admin API answers. */
const noTenant = computed(() => me.value?.mode === 'hosted' && !me.value.tenant)
/** `/me` has answered and tenant calls (sandboxes, policies, secrets) can be made. */
const standalone = computed(() => me.value?.standalone === true)
const tenantReady = computed(() => !!me.value?.mode && !noTenant.value && !standalone.value)

/** Who is signed in, and whether this is local `sbx web` or hosted `sbx-api`. Loaded once. */
export function useMe() {
  if (!loading) loading = load()
  const mode = computed<Mode>(() => me.value?.mode ?? guessMode())
  return {
    me,
    error,
    mode,
    hosted: computed(() => mode.value === 'hosted'),
    ready,
    standalone,
    noTenant,
    tenantReady,
    admin: computed(() => me.value?.admin === true),
    suspended: computed(() => me.value?.suspended === true),
  }
}

/**
 * Runs `fn` once tenant calls can be made: at once if `/me` has answered
 * with a tenant (or in local mode), later when it does, never for an admin
 * without a tenant. App-wide singletons (the stats stream, the policy list)
 * start through this so they do not hammer an API that answers 403.
 */
export function whenTenantReady(fn: () => void): void {
  const { tenantReady: ok } = useMe()
  if (ok.value) {
    fn()
    return
  }
  // Detached: the caller's component may be gone before /me answers.
  const scope = effectScope(true)
  scope.run(() =>
    watch(ok, (now) => {
      if (!now) return
      scope.stop()
      fn()
    }),
  )
}
