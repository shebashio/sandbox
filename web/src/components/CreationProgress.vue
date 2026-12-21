<script setup lang="ts">
import { computed } from 'vue'
import { remote } from '../api/target'
import { creation, stages } from '../composables/useSandboxCreation'
import { useNow } from '../composables/useNow'
import Icon from './Icon.vue'

defineProps<{ compact?: boolean }>()
const now = useNow()
const job = computed(() => creation.value?.job)
const elapsed = computed(() => {
  const seconds = Math.max(0, Math.floor((now.value - (job.value?.startedAtMs ?? now.value)) / 1000))
  return Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0')
})
const labels = { List: 'Check host', Create: 'Prepare image', Start: 'Start VM' }
const title = computed(() => {
  const current = job.value
  if (!current) return creation.value?.notice ? 'Checking the latest request…' : 'Submitting request…'
  if (current.stage === 'List') return 'Checking existing sandboxes'
  if (current.stage === 'Start') return 'Starting the virtual machine'
  if (percent.value === 100) return 'Download complete · Preparing the guest disk'
  const agent = current.template.charAt(0).toUpperCase() + current.template.slice(1)
  return 'Preparing ' + agent + ' sandbox'
})

const mb = (bytes: number) => (bytes / 1_000_000).toFixed(1) + ' MB'
const percent = computed(() => {
  const current = job.value
  if (!current?.totalBytes) return undefined
  if (current.downloadedBytes >= current.totalBytes) return 100
  return Math.min(99.9, Math.round(current.downloadedBytes / current.totalBytes * 1000) / 10)
})
const transfer = computed(() => {
  const current = job.value
  if (!current) return ''
  if (current.totalBytes) return mb(current.downloadedBytes) + ' / ' + mb(current.totalBytes) + ' · ' + percent.value + '%'
  if (current.downloadedBytes) return mb(current.downloadedBytes) + ' downloaded'
  return current.progressUnavailable ? 'Progress unavailable on this host' : 'Checking or reusing cached layers'
})
</script>

<template>
  <div v-if="creation" class="status" :class="{ compact }">
    <div class="line">
      <span class="spinner" aria-hidden="true" />
      <strong role="status">{{ title }}<template v-if="compact && remote"> · {{ remote.name }}</template></strong>
      <span v-if="job" role="timer" aria-label="Elapsed time" class="mono">{{ elapsed }}</span>
    </div>
    <ol v-if="job && !compact" aria-label="Creation progress">
      <li v-for="(stage, i) in stages" :key="stage" :aria-current="stage === job.stage ? 'step' : undefined"
        :class="{ done: i < stages.indexOf(job.stage) }">
        <Icon v-if="i < stages.indexOf(job.stage)" name="check" :size="14" />
        {{ labels[stage] }}
      </li>
    </ol>
    <div v-if="job?.stage === 'Create'" class="download">
      <div class="line">
        <span>Image download</span>
        <strong class="num">{{ transfer }}</strong>
      </div>
      <div class="track" role="progressbar" aria-label="Image download" aria-valuemin="0" aria-valuemax="100"
        :aria-valuenow="percent" :aria-valuetext="transfer">
        <div v-if="percent !== undefined" class="fill" :style="{ width: percent + '%' }" />
        <div v-else class="pending" />
      </div>
      <p v-if="!compact && job.progressUnavailable" class="muted">
        This host’s version of sbxd can prepare the image but can’t report download sizes.
      </p>
      <p v-else-if="!compact" class="muted">
        Only uncached, compressed layers count. The host still needs to build the guest disk after the download.
      </p>
    </div>
    <p v-else-if="job && !compact">
      {{ job.stage === 'List' ? 'Looking for a sandbox that already uses this template and workspace.' : 'Waiting for the guest to report that it’s running.' }}
    </p>
    <p v-if="creation.notice" class="warning">{{ creation.notice }}</p>
    <p v-if="creation.reconnecting" class="warning" role="status">Reconnecting to get the latest progress…</p>
    <p class="muted">{{ job ? 'Setup continues on the server. You can close this tab.' : 'Keep this tab open until the server accepts the request.' }}</p>
  </div>
</template>

<style scoped>
.status { min-width:0; display:grid; gap:16px }
.line { display:flex; align-items:center; gap:10px }
strong { overflow-wrap:anywhere }
.mono { margin-left:auto; color:var(--text-2); font-variant-numeric:tabular-nums }
.spinner { flex:none; height:16px; width:16px; border:2px solid var(--green-deep); border-top-color:var(--green); border-radius:50%; animation:turn .85s linear infinite }
@keyframes turn { to { transform:rotate(360deg) } }
ol { display:flex; gap:5px; list-style:none; padding:0; margin:0 }
li { flex:1; border-top:3px solid var(--rule-strong); padding-top:8px; color:var(--muted); font-size:var(--fs-sm) }
li.done, li[aria-current] { border-color:var(--green); color:var(--green) }
li[aria-current] { color:var(--text); font-weight:600 }
.download { display:grid; gap:8px }
.download .line { flex-wrap:wrap; justify-content:space-between; gap:4px 12px }
.track { height:8px; background:var(--rule-strong); border-radius:4px; overflow:hidden }
.fill, .pending { height:100%; background:var(--green); border-radius:inherit }
.pending { width:25%; animation:slide 1.6s ease-in-out infinite alternate }
@keyframes slide { to { transform:translateX(300%) } }
@media (prefers-reduced-motion:reduce) {
  .spinner, .pending { animation:none }
  .pending { width:100%; background:repeating-linear-gradient(120deg,var(--green) 0 3px,transparent 3px 8px) }
}
p { margin:0; line-height:1.5 }
.warning { color:var(--amber) }
.compact { flex:1; gap:6px; font-size:var(--fs-sm) }
.compact .track { height:5px }
@media (min-width:760px) {
  .compact { grid-template-columns:minmax(0,1fr) minmax(260px, 40%); column-gap:24px }
  .compact .download { grid-column:2; grid-row:1 / 3; align-self:center }
  .compact p { grid-column:1 }
}
</style>
