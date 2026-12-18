import { computed, ref } from 'vue'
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

/** Who is signed in, and whether this is local `sbx web` or hosted `sbx-api`. Loaded once. */
export function useMe() {
  if (!loading) {
    loading = getMe()
      .then((m) => {
        me.value = m
      })
      .catch((e: unknown) => {
        // A GET carries no CSRF check, so a 403 here means this identity
        // is signed in but not provisioned (hosted): nothing else will work.
        if (e instanceof ApiError && e.status === 403) markSessionEnded()
        error.value = e instanceof Error ? e.message : String(e)
      })
  }
  const mode = computed<Mode>(() => me.value?.mode ?? guessMode())
  return {
    me,
    error,
    mode,
    hosted: computed(() => mode.value === 'hosted'),
    ready: computed(() => me.value !== null || error.value !== null),
  }
}
