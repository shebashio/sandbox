<script setup lang="ts">
import { computed, ref } from 'vue'
import type { Sandbox } from '../../api/types'
import InteractiveTerminal from '../../components/InteractiveTerminal.vue'
import KubernetesCommand from '../../components/KubernetesCommand.vue'
import type { ClusterDetail } from '../../composables/useClusterDetail'

const props = defineProps<{ sandbox: Sandbox; active: boolean; cluster?: ClusterDetail }>()
// Keep the session and command output through tab changes, scoped to one target.
const target = computed(() => props.cluster
  ? `cluster:${props.cluster.name}:${props.cluster.box.id}`
  : `local:${props.sandbox.id || props.sandbox.name}`)
const terminal = ref<InstanceType<typeof InteractiveTerminal>>()
defineExpose({ disconnect: () => terminal.value?.disconnect() })
</script>

<template>
  <p v-if="cluster && !cluster.operator" class="muted">Operator access is required to run commands.</p>
  <p v-else-if="cluster && cluster.box.state !== 'running'" class="muted">The sandbox must be running to use the terminal.</p>
  <div v-else :key="target" class="term-tab">
    <InteractiveTerminal
      v-if="!cluster || cluster.live"
      ref="terminal"
      :sandbox="sandbox"
      :active="active"
      :cluster="cluster"
    />
    <KubernetesCommand v-if="cluster" :cluster="cluster" />
  </div>
</template>

<style scoped>
.term-tab {
  display: flex;
  flex-direction: column;
  flex: 1;
  gap: var(--sp-3);
}
</style>
