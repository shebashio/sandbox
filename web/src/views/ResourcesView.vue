<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { useEventStream } from '../api/sse'
import PageHeader from '../components/PageHeader.vue'
import { useStats } from '../composables/useStats'
import { bytes, percent } from '../lib/format'

interface Sample {
  timestampMs: number
  cpuPercent: number | null
  memoryUsedBytes: number | null
  memoryTotalBytes: number | null
  network: { events: number; bytesUp: number; bytesDown: number } | null
}

const { sandboxes, running, loaded, lastError: statsError } = useStats()
const selected = ref('')
const current = computed(() => sandboxes.value.find((s) => s.id === selected.value))
const samples = shallowRef<Sample[]>([])
watch(sandboxes, list => {
  if (!selected.value || !list.some(s => s.id === selected.value)) {
    selected.value = running.value[0]?.id ?? list[0]?.id ?? ''
  }
}, { immediate: true })
watch(selected, () => { samples.value = [] })
const { status, lastError } = useEventStream(
  () => selected.value ? '/api/v1/stream/history?sandbox=' + encodeURIComponent(selected.value) : null,
  {
    snapshot(data) {
      const window = data as { sandboxId: string; samples: Sample[] }
      if (window.sandboxId === selected.value) samples.value = window.samples.slice(-120)
    },
  },
  { onOpen: () => { samples.value = [] } },
)

const time = (ms: number) => new Date(ms).toLocaleTimeString()
const formatBytes = (value: number | null) => value === null ? '—' : bytes(value)
function chart(title: string, read: (s: Sample) => number | null, format: (n: number | null) => string, ceiling = 0) {
  const values = samples.value.map(read)
  const max = Math.max(1, ceiling, ...values.map(n => n ?? 0))
  return {
    title, latest: format(values.at(-1) ?? null),
    bars: samples.value.map((s, i) => ({
      label: time(s.timestampMs) + ' · ' + format(values[i] ?? null),
      height: ((values[i] ?? 0) / max) * 100 + '%',
    })),
  }
}
const charts = computed(() => [
  chart('CPU', s => s.cpuPercent, percent, 100),
  chart('Memory used', s => s.memoryUsedBytes, formatBytes, samples.value.at(-1)?.memoryTotalBytes ?? 0),
  chart('Network events', s => s.network?.events ?? null, n => n?.toLocaleString() ?? '—'),
  chart('Uploaded', s => s.network?.bytesUp ?? null, formatBytes),
  chart('Downloaded', s => s.network?.bytesDown ?? null, formatBytes),
])
</script>

<template>
  <section class="view" aria-labelledby="resources-title">
    <PageHeader heading-id="resources-title" title="Resources" subtitle="Last 120 readings · Network totals per interval">
      <select class="select" v-if="sandboxes.length" v-model="selected" aria-label="Sandbox">
        <option v-for="s in sandboxes" :key="s.id" :value="s.id">{{ s.name || s.id }}</option>
      </select>
    </PageHeader>
    <p v-if="statsError || lastError" role="alert">{{ statsError || lastError }}</p>
    <p v-else-if="!loaded">Loading sandboxes…</p>
    <p v-else-if="!selected">No sandboxes to monitor.</p>
    <template v-else>
      <p class="caption" role="status">
        {{ status === 'open' ? 'Live' : status }} · {{ samples.length }} / 120 readings
        <span v-if="samples.length < 2"> · Gathering baseline…</span>
        <span v-else-if="samples.at(-1)?.memoryUsedBytes == null"> · No guest statistics</span>
      </p>
      <div v-if="current?.state === 'STATE_STOPPED'" class="idle card">
        <span><strong>{{ current.name }}</strong> is stopped. Start it to see CPU and memory readings.</span>
        <RouterLink class="btn" :to="{ name:'sandbox', params:{name: current.name || current.id} }">Open sandbox</RouterLink>
      </div>
      <div class="charts">
      <article v-for="chart in charts" :key="chart.title">
        <header><h2>{{ chart.title }}</h2><strong>{{ chart.latest }}</strong></header>
        <div class="bars" role="img" :aria-label="chart.title + ' · latest ' + chart.latest">
          <span v-for="(bar, i) in chart.bars" :key="i" :title="bar.label" :style="{ height: bar.height }" />
        </div>
        <div v-if="samples.length > 1" class="axis">
          <span>{{ time(samples[0]!.timestampMs) }}</span>
          <span>{{ time(samples[samples.length - 1]!.timestampMs) }}</span>
        </div>
      </article>
      </div>
    </template>
  </section>
</template>

<style scoped>
.idle, .axis { display:flex; align-items:center; gap:8px; justify-content:space-between; flex-wrap:wrap }
.idle { margin-top:14px; padding:14px 18px }
.idle a { text-decoration:none }
.axis { margin-top:6px; font-size:12px; color:var(--muted) }
.charts { display:grid; grid-template-columns:repeat(6, minmax(0,1fr)); column-gap:14px }
.charts article { grid-column:span 2 }
.charts article:nth-child(-n+2) { grid-column:span 3 }
.charts article:nth-child(2) .bars span { background:#91acff }
.charts article:nth-child(n+3) .bars span { background:var(--green) }
@media(max-width:1050px) { .charts { display:block } }
.caption { color: var(--muted); font-size: var(--fs-sm); }
article { margin-top: var(--sp-3); padding: var(--sp-4); background: var(--panel); border: 1px solid var(--rule); border-radius: 8px; }
header { display: flex; justify-content: space-between; align-items: baseline; }
h2 { font-size: 1rem; }
strong { font-variant-numeric: tabular-nums; }
.bars { display: flex; align-items: end; justify-content: end; height: 100px; background:repeating-linear-gradient(0deg,transparent 0 24px,var(--rule) 24px 25px); margin-top: var(--sp-2); border-bottom: 1px solid var(--rule-strong); }
.bars span { flex: 0 0 calc(100% / 120); background: #64cbc1;  }
.bars span:hover { background: white; }
</style>
