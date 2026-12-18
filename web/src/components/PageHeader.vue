<script setup lang="ts">
defineProps<{ title: string; subtitle?: string; headingId?: string }>()
</script>

<template>
  <header class="page-head">
    <div class="titles">
      <slot name="before" />
      <h1 :id="headingId">{{ title }}</h1>
      <p v-if="subtitle" class="sub">{{ subtitle }}</p>
    </div>
    <div v-if="$slots.default" class="actions"><slot /></div>
  </header>
</template>

<style scoped>
.page-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: var(--sp-4);
  flex-wrap: wrap;
  margin-bottom: var(--sp-5);
}
.sub {
  margin-top: 4px;
  color: var(--muted);
  font-size: var(--fs-sm);
}
.actions {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  flex-wrap: wrap;
}
</style>
