<script setup lang="ts">
import { computed } from 'vue'
import { useConfirmState } from '../composables/useConfirm'
import Dialog from './Dialog.vue'

const { pending, answer } = useConfirmState()
const open = computed(() => pending.value !== null)
</script>

<template>
  <Dialog :open="open" :title="pending?.title ?? ''" :width="460" @close="answer(false)">
    <p class="text-2">{{ pending?.message }}</p>
    <pre v-if="pending?.detail" class="detail">{{ pending.detail }}</pre>
    <template #footer>
      <!-- Destructive asks start on Cancel; others on the action. -->
      <button v-if="pending?.danger" type="button" class="btn" autofocus @click="answer(false)">Cancel</button>
      <button v-else type="button" class="btn" @click="answer(false)">Cancel</button>
      <button
        v-if="pending?.danger"
        type="button"
        class="btn btn-danger-solid"
        @click="answer(true)"
      >
        {{ pending?.confirmLabel ?? 'Confirm' }}
      </button>
      <button
        v-else
        type="button"
        class="btn btn-primary"
        autofocus
        @click="answer(true)"
      >
        {{ pending?.confirmLabel ?? 'Confirm' }}
      </button>
    </template>
  </Dialog>
</template>

<style scoped>
.detail {
  margin: var(--sp-4) 0 0;
  padding: var(--sp-3);
  border: 1px solid var(--rule);
  border-radius: var(--radius);
  background: var(--black);
  color: var(--text);
  white-space: pre-wrap;
  word-break: break-all;
}
</style>
