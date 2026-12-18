<script setup lang="ts">
import { computed } from 'vue'
import type { StreamStatus } from '../api/sse'

const props = defineProps<{ status: StreamStatus; accent?: boolean }>()
const label = computed(() =>
  props.status === 'open' ? 'Live' : props.status === 'reconnecting' ? 'Reconnecting…' : props.status === 'connecting' ? 'Connecting…' : 'Offline',
)
</script>

<template>
  <span class="live" :class="[`live-${status}`, { accent }]" role="status">
    <span class="dot" aria-hidden="true" />{{ label }}
  </span>
</template>

<style scoped>
.live {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: var(--fs-xs);
  font-weight: 600;
  color: var(--muted);
  letter-spacing: 0.02em;
}
.dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--faint);
}
.live-open .dot {
  background: var(--grey);
}
.live-open.accent .dot {
  background: var(--green);
  box-shadow: 0 0 0 3px rgba(115, 239, 75, 0.16);
}
.live-reconnecting .dot,
.live-connecting .dot {
  background: var(--amber);
  animation: blink 1s infinite;
}
@keyframes blink {
  50% {
    opacity: 0.3;
  }
}
</style>
