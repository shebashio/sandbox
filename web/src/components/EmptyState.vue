<script setup lang="ts">
import Icon from './Icon.vue'
import type { IconName } from './icons'

withDefaults(defineProps<{ title: string; text?: string; icon?: IconName; brand?: boolean }>(), {
  text: '',
  icon: 'info',
  brand: false,
})
</script>

<template>
  <div class="empty" :class="{ brand }">
    <div v-if="brand" class="slash" aria-hidden="true" />
    <div v-else class="glyph" aria-hidden="true"><Icon :name="icon" :size="22" /></div>
    <h2>{{ title }}</h2>
    <p v-if="text" class="text">{{ text }}</p>
    <div v-if="$slots.default" class="actions"><slot /></div>
  </div>
</template>

<style scoped>
.empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: var(--sp-3);
  padding: var(--sp-7) var(--sp-5);
  text-align: center;
}
.glyph {
  display: grid;
  place-items: center;
  width: 44px;
  height: 44px;
  border: 1px solid var(--rule-strong);
  border-radius: 50%;
  color: var(--text-2);
}
.slash {
  width: 64px;
  height: 92px;
  margin-bottom: var(--sp-3);
  background: var(--slash);
  clip-path: polygon(62% 0, 100% 0, 38% 100%, 0 100%);
}
.brand h2 {
  font-size: var(--fs-xl);
}
.text {
  max-width: 460px;
  color: var(--muted);
}
.actions {
  display: flex;
  gap: var(--sp-2);
  margin-top: var(--sp-2);
}
</style>
