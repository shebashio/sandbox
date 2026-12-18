import { onScopeDispose, ref, getCurrentScope, type Ref } from 'vue'

const now = ref(Date.now())
let users = 0
let timer: ReturnType<typeof setInterval> | null = null

/** A clock ref that ticks every second while any component uses it (for relative times). */
export function useNow(): Ref<number> {
  users++
  if (!timer) timer = setInterval(() => (now.value = Date.now()), 1000)
  if (getCurrentScope()) {
    onScopeDispose(() => {
      users--
      if (users === 0 && timer) {
        clearInterval(timer)
        timer = null
      }
    })
  }
  return now
}
