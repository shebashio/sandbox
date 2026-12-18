<script setup lang="ts">
import { ref } from 'vue'
import { useFilterShortcut } from '../composables/useFilterShortcut'
import Icon from './Icon.vue'

withDefaults(defineProps<{ modelValue: string; placeholder?: string; label?: string }>(), {
  placeholder: 'Filter',
  label: 'Filter',
})
const emit = defineEmits<{ 'update:modelValue': [v: string] }>()
const input = ref<HTMLInputElement | null>(null)
useFilterShortcut(input)

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape') {
    emit('update:modelValue', '')
    input.value?.blur()
  }
}
defineExpose({ focus: () => input.value?.focus() })
</script>

<template>
  <label class="filter">
    <span class="sr-only">{{ label }}</span>
    <Icon name="search" :size="14" />
    <input
      ref="input"
      type="search"
      class="input"
      :placeholder="placeholder"
      :value="modelValue"
      autocomplete="off"
      spellcheck="false"
      @input="emit('update:modelValue', ($event.target as HTMLInputElement).value)"
      @keydown="onKey"
    />
    <kbd aria-hidden="true">/</kbd>
  </label>
</template>

<style scoped>
.filter {
  position: relative;
  display: inline-flex;
  align-items: center;
  width: 260px;
  max-width: 100%;
}
.filter > svg {
  position: absolute;
  left: 10px;
  color: var(--muted);
  pointer-events: none;
}
.filter .input {
  height: 32px;
  padding-left: 30px;
  padding-right: 30px;
  font-size: var(--fs-sm);
}
.filter kbd {
  position: absolute;
  right: 8px;
  pointer-events: none;
}
.filter .input:focus + kbd {
  display: none;
}
.filter .input::-webkit-search-cancel-button {
  filter: grayscale(1);
}
</style>
