import { ref } from 'vue'
import { errorMessage } from '../api/client'
import { toast } from './useToasts'

export type Outcome<T> = { ok: true; value: T } | { ok: false }

/**
 * Runs mutations with a busy flag per key, a toast for the result, and the
 * server's message on failure.
 */
export function useAction() {
  const busy = ref<Record<string, boolean>>({})
  async function run<T>(
    key: string,
    fn: () => Promise<T>,
    success?: string | ((r: T) => string),
  ): Promise<Outcome<T>> {
    if (busy.value[key]) return { ok: false }
    busy.value = { ...busy.value, [key]: true }
    try {
      const value = await fn()
      if (success) toast(typeof success === 'function' ? success(value) : success, 'success')
      return { ok: true, value }
    } catch (e) {
      toast(errorMessage(e), 'error')
      return { ok: false }
    } finally {
      const next = { ...busy.value }
      delete next[key]
      busy.value = next
    }
  }
  const isBusy = (key: string) => !!busy.value[key]
  return { run, isBusy }
}
