<script setup lang="ts">
import type { Sandbox } from '../../api/types'
import ActivityFeed from '../../components/ActivityFeed.vue'
import type { ClusterDetail } from '../../composables/useClusterDetail'

defineProps<{ sandbox: Sandbox; cluster?: ClusterDetail }>()
</script>

<template>
  <p v-if="!cluster && sandbox.monitor === 'unsupported'" class="note">
    This sandbox's guest predates the command monitor. Stop it and run <strong>Upgrade</strong> in Settings to record activity.
  </p>
  <p v-else-if="!cluster && sandbox.monitor === 'unavailable'" class="note">The guest's kernel refused the command monitor; nothing is recorded.</p>
  <ActivityFeed :key="cluster ? 'cluster' : 'local'" :sandbox-id="sandbox.id ?? ''" :cluster="cluster" />
</template>

<style scoped>
.note {
  margin-bottom: var(--sp-3);
  color: var(--amber);
  font-size: var(--fs-sm);
}
</style>
