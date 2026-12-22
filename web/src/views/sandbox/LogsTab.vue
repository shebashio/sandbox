<script setup lang="ts">
import { computed, nextTick, ref, shallowRef, watch } from 'vue'
import { unixMillis } from '../../api/proto'
import { useEventStream } from '../../api/sse'
import type { Sandbox, SandboxLogEntry } from '../../api/types'
import EmptyState from '../../components/EmptyState.vue'
import FilterInput from '../../components/FilterInput.vue'
import Icon from '../../components/Icon.vue'
import LiveDot from '../../components/LiveDot.vue'
import type { ClusterDetail } from '../../composables/useClusterDetail'
import { absolute, clock } from '../../lib/format'

const props = defineProps<{ sandbox: Sandbox; cluster?: ClusterDetail }>()
const MAX = 5000
const SHOWN = 2000

interface Line {
  n: number
  at: Date | null
  source: 'console' | 'daemon' | 'other' | 'journal'
  level?: string
  kind: string
  text: string
  fields?: string
}

const localLines = shallowRef<Line[]>([])
let seq = 0
const opened = ref(false)
const filter = ref('')
const source = ref<'all' | 'console' | 'daemon'>('all')
const kind = ref('')
const follow = ref(true)
const box = ref<HTMLElement | null>(null)

function toLine(e: SandboxLogEntry): Line {
  const fields = Object.entries(e.fields ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join(' ')
  return {
    n: seq++,
    at: unixMillis(e.timeUnixMs),
    source: e.source === 'SANDBOX_LOG_SOURCE_CONSOLE' ? 'console' : e.source === 'SANDBOX_LOG_SOURCE_DAEMON' ? 'daemon' : 'other',
    level: e.level ?? '',
    kind: e.kind ?? '',
    text: e.text ?? '',
    fields,
  }
}

let pending: Line[] = []
let flushQueued = false
function flush() {
  flushQueued = false
  if (!pending.length) return
  const next = localLines.value.concat(pending)
  pending = []
  localLines.value = next.length > MAX ? next.slice(next.length - MAX) : next
}

const url = computed(() => {
  if (props.cluster) return null
  return `/api/v1/stream/logs/${encodeURIComponent(props.sandbox.id || props.sandbox.name || '')}?tail=2000`
})
watch(url, () => {
  pending = []
  localLines.value = []
  opened.value = false
})
const { status, lastError } = useEventStream(
  url,
  {
    entry: (d) => {
      pending.push(toLine(d as SandboxLogEntry))
      if (!flushQueued) {
        flushQueued = true
        requestAnimationFrame(flush)
      }
    },
  },
  {
    onOpen: () => {
      // The stream replays its tail on every (re)connect.
      pending = []
      localLines.value = []
      opened.value = true
    },
  },
)

const lines = computed<Line[]>(() => {
  if (!props.cluster) return localLines.value
  // Reverse the snapshot for tailing without changing Activity's newest-first order.
  return [...props.cluster.events].reverse().map((event, n): Line => ({
    n, at: new Date(event.at * 1000), source: 'journal', kind: event.kind, text: event.message,
  }))
})
// Keep a selected kind available even if it rolls out of the recent journal.
const kinds = computed(() => [...new Set([...lines.value.map(l => l.kind), kind.value])].filter(Boolean).sort())
const loading = computed(() => props.cluster
  ? props.cluster.loadingEvents && !lines.value.length && !props.cluster.eventError
  : !opened.value)
const shown = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const out = lines.value.filter(l => {
    if (l.source === 'journal') {
      if (kind.value && l.kind !== kind.value) return false
    } else if (source.value !== 'all' && l.source !== source.value) return false
    return !q || l.text.toLowerCase().includes(q) || l.kind.toLowerCase().includes(q) || l.fields?.toLowerCase().includes(q)
  })
  return out.length > SHOWN ? out.slice(out.length - SHOWN) : out
})

function scrollToEnd() {
  const el = box.value
  if (el && follow.value) el.scrollTop = el.scrollHeight
}
function onScroll() {
  const el = box.value
  if (!el) return
  follow.value = el.scrollHeight - el.scrollTop - el.clientHeight < 24
}
function resume() {
  follow.value = true
  void nextTick(scrollToEnd)
}
watch(shown, () => void nextTick(scrollToEnd), { immediate: true })
</script>

<template>
  <div class="logs">
    <div class="toolbar">
      <FilterInput v-model="filter" placeholder="Filter logs" label="Filter logs" />
      <select v-if="cluster" v-model="kind" class="select" aria-label="Event kind">
        <option value="">All events</option>
        <option v-for="k in kinds" :key="k" :value="k">{{ k }}</option>
      </select>
      <div v-else class="segmented" role="group" aria-label="Source">
        <button v-for="s in ['all', 'console', 'daemon'] as const" :key="s" type="button" :aria-pressed="source === s" @click="source = s">
          {{ s === 'all' ? 'All' : s === 'console' ? 'Console' : 'Daemon' }}
        </button>
      </div>
      <span class="spacer" />
      <span class="muted count num">{{ shown.length }} {{ cluster ? 'of ' + lines.length : 'lines' }}</span>
      <button v-if="cluster" type="button" class="icon-btn" aria-label="Refresh events"
        :disabled="cluster.loadingEvents" @click="cluster.refreshEvents()"><Icon name="refresh" /></button>
      <LiveDot v-else :status="status" />
    </div>
    <p v-if="cluster?.eventError" role="alert" class="danger-text small">{{ cluster.eventError }}</p>
    <p v-if="cluster" class="muted small">
      Kubernetes provides a sanitized journal of recent events. Raw console and daemon logs are unavailable.
    </p>
    <p v-else-if="lastError" class="danger-text small" role="alert">{{ lastError }}</p>
    <div ref="box" class="box" tabindex="0" aria-label="Sandbox log" role="log" @scroll="onScroll">
      <div v-if="loading" class="pad" aria-busy="true">
        <span v-for="i in 8" :key="i" class="skeleton" :style="{ width: `${25 + ((i * 17) % 60)}%` }" />
      </div>
      <EmptyState v-else-if="lines.length && !shown.length" icon="terminal" title="No lines match" text="Try another filter." />
      <EmptyState v-else-if="!lines.length && !cluster" icon="terminal" title="Nothing logged yet"
        text="Console output and daemon events appear here as they happen." />
      <EmptyState v-else-if="!lines.length && !cluster?.eventError" icon="terminal" title="No recent events" />
      <div v-for="l in shown" :key="l.n" class="line" :class="[`src-${l.source}`, l.level && `lvl-${l.level.toLowerCase()}`]">
        <time class="t" :title="absolute(l.at)">{{ clock(l.at) }}</time>
        <span class="badge" :class="`badge-${l.source}`">{{ l.source }}</span>
        <span class="msg">
          <span v-if="l.level && l.level !== 'INFO'" class="lvl">{{ l.level }}</span>
          <span v-if="l.kind" class="kind">{{ l.kind }}</span>
          {{ l.text }}
          <span v-if="l.fields" class="fields">{{ l.fields }}</span>
        </span>
      </div>
    </div>
    <button v-if="!follow" type="button" class="btn btn-sm jump" @click="resume">
      <Icon name="down" :size="13" /> Paused · jump to latest
    </button>
  </div>
</template>

<style scoped>
.logs {
  position: relative;
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 360px;
  gap: var(--sp-3);
}
.toolbar {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
}
.spacer {
  flex: 1;
}
.select {
  height: 32px;
  width: auto;
  font-size: var(--fs-sm);
}
.count {
  font-size: var(--fs-xs);
}
.small {
  font-size: var(--fs-sm);
}
.box {
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: 8px 0;
  border: 1px solid var(--rule);
  border-radius: var(--radius-lg);
  background: #000;
  font-family: var(--font-mono);
  font-size: 12px;
  line-height: 1.6;
}
.pad {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 16px;
}
.line {
  display: grid;
  grid-template-columns: 70px 64px 1fr;
  gap: 10px;
  padding: 0 16px;
  color: var(--text-2);
}
.line:hover {
  background: var(--hover);
}
.t {
  color: var(--faint);
}
.badge {
  align-self: center;
  justify-self: start;
  padding: 0 6px;
  border-radius: 3px;
  font-size: 10px;
  line-height: 16px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  border: 1px solid var(--rule-strong);
  color: var(--muted);
}
.badge-daemon {
  background: var(--card);
  border-color: var(--card);
  color: var(--text);
}
.msg {
  white-space: pre-wrap;
  word-break: break-word;
  color: var(--text);
}
.src-console .msg {
  color: var(--text-2);
}
.kind {
  margin-right: 8px;
  color: var(--grey);
  font-weight: 600;
}
.lvl {
  margin-right: 8px;
  color: var(--amber);
  font-weight: 600;
}
.lvl-error .lvl {
  color: var(--red);
}
.fields {
  margin-left: 8px;
  color: var(--muted);
}
.jump {
  position: absolute;
  right: 20px;
  bottom: 16px;
  background: var(--card);
}
</style>
