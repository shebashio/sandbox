<script setup lang="ts">
import type { Sandbox } from '../../api/types'
import ActivityFeed from '../../components/ActivityFeed.vue'

defineProps<{ sandbox: Sandbox }>()
</script>

<template>
  <p v-if="sandbox.monitor === 'unsupported'" class="note">
    This sandbox's guest predates the command monitor. Stop it and run <strong>Upgrade</strong> in Settings to record activity.
  </p>
  <p v-else-if="sandbox.monitor === 'unavailable'" class="note">The guest's kernel refused the command monitor; nothing is recorded.</p>
  <ActivityFeed :sandbox-id="sandbox.id ?? ''" />
</template>

<style scoped>
.note {
  margin-bottom: var(--sp-3);
  color: var(--amber);
  font-size: var(--fs-sm);
}
</style>
