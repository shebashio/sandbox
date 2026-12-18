<script setup lang="ts">
import { computed } from 'vue'

const props = withDefaults(
  defineProps<{ values: readonly number[]; width?: number; height?: number; max?: number; capacity?: number; label?: string }>(),
  { width: 72, height: 20, max: 100, capacity: 60, label: 'CPU history' },
)

const points = computed(() => {
  const vs = props.values
  if (vs.length < 2) return ''
  const step = props.width / Math.max(1, props.capacity - 1)
  const start = props.width - step * (vs.length - 1)
  return vs
    .map((v, i) => {
      const x = start + i * step
      const y = props.height - 1 - (Math.min(props.max, Math.max(0, v)) / props.max) * (props.height - 2)
      return `${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
})
const area = computed(() => {
  if (!points.value) return ''
  const first = points.value.split(' ')[0]?.split(',')[0] ?? '0'
  return `M${first},${props.height} L${points.value.replace(/ /g, ' L')} L${props.width},${props.height} Z`
})
</script>

<template>
  <svg
    class="spark"
    :width="width"
    :height="height"
    :viewBox="`0 0 ${width} ${height}`"
    role="img"
    :aria-label="values.length ? `${label}: latest ${Math.round(values[values.length - 1] ?? 0)}%` : `${label}: no data`"
  >
    <line :x1="0" :x2="width" :y1="height - 0.5" :y2="height - 0.5" class="base" />
    <path v-if="area" :d="area" class="fill" />
    <polyline v-if="points" :points="points" class="line" />
  </svg>
</template>

<style scoped>
.spark {
  display: block;
  overflow: visible;
}
.base {
  stroke: var(--rule);
  stroke-width: 1;
}
.fill {
  fill: rgba(255, 255, 255, 0.06);
}
.line {
  fill: none;
  stroke: var(--grey);
  stroke-width: 1.25;
  stroke-linejoin: round;
  stroke-linecap: round;
}
</style>
