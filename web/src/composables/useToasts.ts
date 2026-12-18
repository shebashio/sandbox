import { ref } from 'vue'

export type ToastKind = 'success' | 'error' | 'info'

export interface Toast {
  id: number
  kind: ToastKind
  text: string
}

const toasts = ref<Toast[]>([])
let next = 1

export function dismissToast(id: number): void {
  toasts.value = toasts.value.filter((t) => t.id !== id)
}

/** Shows a short message; errors stay longer. */
export function toast(text: string, kind: ToastKind = 'success'): void {
  const id = next++
  toasts.value = [...toasts.value.slice(-4), { id, kind, text }]
  setTimeout(() => dismissToast(id), kind === 'error' ? 9000 : 4500)
}

export function useToasts() {
  return { toasts, dismiss: dismissToast }
}
