<script setup lang="ts">
import type { FieldRow } from './types'

defineProps<{ rows: readonly FieldRow[] }>()
</script>

<template>
  <dl class="fields">
    <template v-for="r in rows" :key="r.label">
      <dt>{{ r.label }}</dt>
      <dd :class="{ mono: r.mono }" :title="r.title">{{ r.value || '—' }}</dd>
    </template>
  </dl>
</template>

<style scoped>
.fields {
  display: grid;
  grid-template-columns: minmax(110px, max-content) 1fr;
  gap: 10px var(--sp-5);
  margin: 0;
  font-size: var(--fs-sm);
}
dt {
  color: var(--muted);
}
dd {
  margin: 0;
  color: var(--text);
  word-break: break-word;
}
</style>
