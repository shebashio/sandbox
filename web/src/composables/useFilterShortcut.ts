import { onBeforeUnmount, onMounted, type Ref } from 'vue'

function typing(t: EventTarget | null): boolean {
  if (!(t instanceof HTMLElement)) return false
  return t.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(t.tagName) || !!t.closest('.xterm')
}

/** `/` focuses this view's filter box (unless the user is typing somewhere or a dialog is open). */
export function useFilterShortcut(input: Ref<HTMLInputElement | null | { focus: () => void }>): void {
  const onKey = (e: KeyboardEvent) => {
    if (e.key !== '/' || e.metaKey || e.ctrlKey || e.altKey) return
    if (typing(e.target) || document.querySelector('dialog[open]')) return
    if (!input.value) return
    e.preventDefault()
    input.value.focus()
  }
  onMounted(() => window.addEventListener('keydown', onKey))
  onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
}
