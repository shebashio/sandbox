<script setup lang="ts">
import { computed } from 'vue'
import type { ClusterSandbox } from '../api/kubernetes'
import type { State } from '../api/types'

const props = defineProps<{ clusterState?: ClusterSandbox['state']; state?: State | undefined; busy?: string | undefined }>()

const LABELS: Record<State, string> = {
  STATE_UNSPECIFIED: 'unknown',
  STATE_CREATED: 'created',
  STATE_STARTING: 'starting',
  STATE_RUNNING: 'running',
  STATE_STOPPING: 'stopping',
  STATE_STOPPED: 'stopped',
  STATE_ERROR: 'error',
}

const state = computed<State>(() => props.state ?? 'STATE_UNSPECIFIED')
const label = computed(() => props.busy ?? props.clusterState ?? LABELS[state.value])
const tone = computed(() => {
  if (props.clusterState) {
    switch (props.clusterState) {
      case 'failed': return 'error'
      case 'running': return 'running'
      case 'saved': return 'saved'
      case 'stopped':
      case 'retained': return 'idle'
      default: return 'pending'
    }
  }
  if (props.busy) return 'pending'
  switch (state.value) {
    case 'STATE_RUNNING':
      return 'running'
    case 'STATE_STARTING':
    case 'STATE_STOPPING':
      return 'pending'
    case 'STATE_ERROR':
      return 'error'
    case 'STATE_STOPPED':
    case 'STATE_CREATED':
      return 'idle'
    default:
      return 'unknown'
  }
})
</script>

<template>
  <span class="state" :class="`state-${tone}`" :data-state="clusterState ?? state">
    <span class="dot" aria-hidden="true" />
    <span>{{ label }}</span>
  </span>
</template>

<style scoped>
.state {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 4px 9px;
  background: var(--panel-raised);
  border-radius: 20px;
  text-transform: capitalize;
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--text-2);
  white-space: nowrap;
}
.dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--faint);
  flex: none;
}
.state-running {
  color: var(--green);
  background: #1c3425;
}
.state-running .dot {
  background: var(--green);
  box-shadow: 0 0 0 3px rgba(115, 239, 75, 0.16);
}
.state-saved { color: var(--amber) }
.state-saved .dot { background: currentColor }
.state-pending .dot {
  background: transparent;
  border: 1.5px solid var(--grey);
  animation: pulse 1.2s ease-in-out infinite;
}
.state-error {
  color: var(--red);
}
.state-error .dot {
  background: var(--red);
}
.state-idle .dot {
  background: transparent;
  border: 1.5px solid var(--muted);
}
@keyframes pulse {
  50% {
    opacity: 0.3;
  }
}
</style>
