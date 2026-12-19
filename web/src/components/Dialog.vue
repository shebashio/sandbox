<script setup lang="ts">
import { remote } from '../api/target'
import { nextTick, onBeforeUnmount, ref, useId, watch } from 'vue'
import Icon from './Icon.vue'

const props = withDefaults(
  defineProps<{ open: boolean; title: string; description?: string; width?: number; variant?: 'modal' | 'drawer' }>(),
  { width: 520, variant: 'modal', description: '' },
)
const emit = defineEmits<{ close: [] }>()
const el = ref<HTMLDialogElement | null>(null)
const id = useId()
let opener: Element | null = null

function show() {
  const d = el.value
  if (!d || d.open) return
  opener = document.activeElement
  if (typeof d.showModal === 'function') d.showModal()
  else d.setAttribute('open', '')
  void nextTick(() => {
    const first =
      d.querySelector<HTMLElement>('[autofocus]') ??
      d.querySelector<HTMLElement>('input:not([type=hidden]):not(:disabled), select:not(:disabled), textarea:not(:disabled)') ??
      d.querySelector<HTMLElement>('.body button, .foot button')
    first?.focus()
  })
}
function hide() {
  const d = el.value
  if (!d) return
  if (typeof d.close === 'function' && d.open) d.close()
  else d.removeAttribute('open')
  if (opener instanceof HTMLElement && document.contains(opener)) opener.focus()
  opener = null
}

watch(
  () => props.open,
  (o) => void nextTick(() => (o ? show() : hide())),
  { immediate: true },
)
onBeforeUnmount(hide)

function onCancel(e: Event) {
  e.preventDefault()
  emit('close')
}
function onBackdrop(e: MouseEvent) {
  if (e.target === el.value) emit('close')
}
</script>

<template>
  <dialog
    ref="el"
    class="dialog"
    :class="`dialog-${variant}`"
    :style="variant === 'modal' ? { width: `min(${width}px, calc(100vw - 32px))` } : { width: `min(${width}px, 100vw)` }"
    :aria-labelledby="`${id}-title`"
    :aria-describedby="description ? `${id}-desc` : undefined"
    @cancel="onCancel"
    @mousedown="onBackdrop"
  >
    <template v-if="open">
      <header class="head">
        <div>
          <h2 :id="`${id}-title`">{{ title }}<span v-if="remote" class="muted"> · {{ remote.name }}</span></h2>
          <p v-if="description" :id="`${id}-desc`" class="desc">{{ description }}</p>
        </div>
        <button type="button" class="icon-btn" aria-label="Close" @click="emit('close')">
          <Icon name="x" />
        </button>
      </header>
      <div class="body"><slot /></div>
      <footer v-if="$slots.footer" class="foot"><slot name="footer" /></footer>
    </template>
  </dialog>
</template>

<style scoped>
.dialog {
  padding: 0;
  border: 1px solid var(--rule-strong);
  border-radius: var(--radius-lg);
  background: var(--panel);
  color: var(--text);
  box-shadow: var(--shadow);
  max-height: calc(100vh - 48px);
}
.dialog[open] {
  display: flex;
  flex-direction: column;
  animation: rise 160ms var(--ease);
}
.dialog::backdrop {
  background: rgba(0, 0, 0, 0.72);
  backdrop-filter: blur(2px);
}
.dialog-drawer {
  margin: 0 0 0 auto;
  height: 100vh;
  max-height: 100vh;
  border-radius: 0;
  border-width: 0 0 0 1px;
}
.dialog-drawer[open] {
  animation: slide 180ms var(--ease);
}
.head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: var(--sp-4);
  padding: var(--sp-5) var(--sp-5) var(--sp-3);
}
.desc {
  margin-top: 6px;
  color: var(--muted);
  font-size: var(--fs-sm);
}
.body {
  padding: var(--sp-2) var(--sp-5) var(--sp-5);
  overflow: auto;
  flex: 1;
}
.foot {
  display: flex;
  justify-content: flex-end;
  gap: var(--sp-2);
  padding: var(--sp-4) var(--sp-5);
  border-top: 1px solid var(--rule);
}
@keyframes rise {
  from {
    opacity: 0;
    transform: translateY(6px) scale(0.99);
  }
}
@keyframes slide {
  from {
    transform: translateX(24px);
    opacity: 0;
  }
}
@media (max-width:560px) {
  .dialog { --sp-5:16px; max-height:calc(100dvh - 24px) }
  .dialog-drawer { max-height:100dvh }
}
</style>
