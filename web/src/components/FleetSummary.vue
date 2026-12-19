<script setup lang="ts">
import { computed } from 'vue'
import { num } from '../api/proto'
import { useStats } from '../composables/useStats'
import { bytes, mib, percent } from '../lib/format'

const { summary, sandboxes } = useStats()
const cpus = computed(() => sandboxes.value.reduce((n, s) => n + (s.cpus ?? 0), 0))
const memory = computed(() => sandboxes.value.reduce((n, s) => n + num(s.memoryMib), 0))
</script>

<template>
  <dl aria-label="Sandbox resources">
    <div>
      <dt>Running</dt>
      <dd>{{ summary.running }} <small>of {{ summary.total }}</small></dd>
    </div>
    <div>
      <dt>{{ summary.running ? 'Average CPU' : 'Configured CPUs' }}</dt>
      <dd>{{ summary.running ? percent(summary.avgCpu) : cpus || '—' }}</dd>
    </div>
    <div>
      <dt>{{ summary.running ? 'Memory used' : 'Configured RAM' }}</dt>
      <dd v-if="summary.reporting">{{ bytes(summary.memUsed) }} <small>/ {{ bytes(summary.memTotal) }}</small></dd>
      <dd v-else>{{ summary.running ? '—' : mib(memory) }}</dd>
    </div>
  </dl>
</template>

<style scoped>
dl {
  display:flex;
  flex-wrap: wrap;
  gap: 22px 0;
  margin:0 0 24px;
  padding:26px 0;
  border:1px solid var(--rule);
  border-radius:var(--radius-lg);
  background: url('/fleet.svg') right center / auto 100% no-repeat, linear-gradient(105deg,#181e26 45%,#142a26);
}
div { padding:0 clamp(24px,4vw,72px); border-right:1px solid var(--rule) }
div:last-child { border:0 }
dt,small { color:var(--muted); font-size:14px; font-weight:400 }
dd { margin:6px 0 0; font-size:27px; font-weight:700; line-height:1.2; font-variant-numeric:tabular-nums }
@media(max-width:1190px) { div { padding:0 20px } dl { background-size: 190px auto, cover } }
@media(max-width:780px) {
  dl { background:var(--panel); justify-content:space-around; padding:16px 0 }
  div { padding:0 6px; border:none }
  dd { font-size:17px }
  dt,small { font-size:12px }
  small { display:block }
}
</style>
