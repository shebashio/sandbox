<script setup lang="ts">
import type { ClusterTemplate } from '../api/kubernetes'

const labels = { claude: 'Claude', codex: 'Codex', gemini: 'Gemini', base: 'Base' } as const
const defaults = Object.keys(labels) as ClusterTemplate[]
defineProps<{ choices?: readonly ClusterTemplate[]; disabled?: boolean; modelValue: string }>()
const emit = defineEmits<{ 'update:modelValue': [choice: ClusterTemplate] }>()
</script>

<template>
  <fieldset class="field" :disabled="disabled">
    <legend class="label">Agent template</legend>
    <div class="segmented" role="radiogroup" aria-label="Agent template">
      <button v-for="id in choices ?? defaults" :key="id" type="button" role="radio" :value="id"
        :aria-checked="modelValue === id" @click="emit('update:modelValue', id)">
        {{ labels[id] }}
      </button>
    </div>
    <slot />
  </fieldset>
</template>

<style scoped>
.segmented { display:grid; grid-auto-flow:column; grid-auto-columns:1fr }
.segmented button { padding:0 3px; height:36px }
fieldset { min-width:0; margin:0; padding:0; border:0 }
legend { margin-bottom:6px; font-size:var(--fs-sm); font-weight:600; color:var(--text-2) }
</style>
