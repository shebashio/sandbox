import { ref } from 'vue'

export interface ConfirmRequest {
  title: string
  message: string
  /** Monospace detail shown under the message (what exactly will change). */
  detail?: string
  confirmLabel?: string
  danger?: boolean
}

interface Pending extends ConfirmRequest {
  resolve: (ok: boolean) => void
}

const pending = ref<Pending | null>(null)

/** Opens the app's confirm dialog; resolves true when the user confirms. */
export function confirm(req: ConfirmRequest): Promise<boolean> {
  pending.value?.resolve(false)
  return new Promise((resolve) => {
    pending.value = { ...req, resolve }
  })
}

export function useConfirmState() {
  const answer = (ok: boolean) => {
    const p = pending.value
    pending.value = null
    p?.resolve(ok)
  }
  return { pending, answer }
}
