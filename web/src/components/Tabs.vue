<script setup lang="ts">
import { ref } from 'vue'
import type { TabDef } from './types'

const props = defineProps<{ tabs: readonly TabDef[]; modelValue: string; label: string }>()
const emit = defineEmits<{ 'update:modelValue': [id: string] }>()
const refs = ref<HTMLButtonElement[]>([])

function onKey(e: KeyboardEvent, i: number) {
  const n = props.tabs.length
  let j = -1
  if (e.key === 'ArrowRight') j = (i + 1) % n
  else if (e.key === 'ArrowLeft') j = (i - 1 + n) % n
  else if (e.key === 'Home') j = 0
  else if (e.key === 'End') j = n - 1
  if (j < 0) return
  e.preventDefault()
  const t = props.tabs[j]
  if (!t) return
  emit('update:modelValue', t.id)
  refs.value[j]?.focus()
}
</script>

<template>
  <div class="tabs" role="tablist" :aria-label="label">
    <button
      v-for="(t, i) in tabs"
      :id="`tab-${t.id}`"
      :key="t.id"
      ref="refs"
      type="button"
      role="tab"
      class="tab"
      :aria-selected="t.id === modelValue"
      :aria-controls="`panel-${t.id}`"
      :tabindex="t.id === modelValue ? 0 : -1"
      @click="emit('update:modelValue', t.id)"
      @keydown="onKey($event, i)"
    >
      {{ t.label }}
      <span v-if="t.count" class="count num">{{ t.count }}</span>
    </button>
  </div>
</template>

<style scoped>
.tabs {
  display: flex;
  gap: 2px;
  border-bottom: 1px solid var(--rule);
  overflow-x: auto;
  flex-shrink: 0;
  flex-wrap: wrap;
}
.tab {
  position: relative;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  height: 40px;
  padding: 0 12px;
  border: 0;
  background: transparent;
  color: var(--muted);
  font-family: var(--font-body);
  font-weight: 600;
  font-size: var(--fs-sm);
  white-space: nowrap;
  cursor: pointer;
}
.tab:hover {
  color: var(--text);
}
.tab[aria-selected='true'] {
  color: var(--text);
}
.tab[aria-selected='true']::after {
  content: '';
  position: absolute;
  left: 8px;
  right: 8px;
  bottom: 0;
  height: 2px;
  background: var(--green);
  border-radius: 2px;
}
.count {
  padding: 0 6px;
  border-radius: 999px;
  background: var(--card);
  color: var(--text-2);
  font-size: var(--fs-xs);
  line-height: 17px;
}
</style>
