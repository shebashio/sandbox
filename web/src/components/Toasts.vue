<script setup lang="ts">
import { useToasts } from '../composables/useToasts'
import Icon from './Icon.vue'

const { toasts, dismiss } = useToasts()
</script>

<template>
  <div class="toasts" role="status" aria-live="polite" aria-relevant="additions">
    <TransitionGroup name="toast">
      <div v-for="t in toasts" :key="t.id" class="toast" :class="`toast-${t.kind}`" :role="t.kind === 'error' ? 'alert' : undefined">
        <Icon :name="t.kind === 'error' ? 'alert' : t.kind === 'info' ? 'info' : 'check'" :size="16" />
        <span class="text">{{ t.text }}</span>
        <button type="button" class="icon-btn" aria-label="Dismiss" @click="dismiss(t.id)">
          <Icon name="x" :size="14" />
        </button>
      </div>
    </TransitionGroup>
  </div>
</template>

<style scoped>
.toasts {
  position: fixed;
  right: var(--sp-5);
  bottom: var(--sp-5);
  z-index: 100;
  display: flex;
  flex-direction: column;
  gap: var(--sp-2);
  width: min(400px, calc(100vw - 32px));
  pointer-events: none;
}
.toast {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 10px 8px 10px 14px;
  border: 1px solid var(--rule-strong);
  border-radius: var(--radius);
  background: var(--card);
  color: var(--text);
  box-shadow: var(--shadow);
  font-size: var(--fs-sm);
  pointer-events: auto;
}
.toast svg {
  margin-top: 2px;
  flex: none;
}
.toast-error {
  border-color: rgba(255, 95, 86, 0.6);
}
.toast-error > svg {
  color: var(--red);
}
.text {
  flex: 1;
  word-break: break-word;
  padding-top: 1px;
}
.toast .icon-btn {
  width: 22px;
  height: 22px;
}
.toast-enter-active,
.toast-leave-active {
  transition: all 180ms var(--ease);
}
.toast-enter-from,
.toast-leave-to {
  opacity: 0;
  transform: translateY(8px);
}
</style>
