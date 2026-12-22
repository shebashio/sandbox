<script setup lang="ts">
import { computed, ref } from 'vue'
import type { ClusterEvent } from '../api/kubernetes'
import { unixNanos } from '../api/proto'
import { useEventStream } from '../api/sse'
import type { ProcessEvent } from '../api/types'
import type { ClusterDetail } from '../composables/useClusterDetail'
import { useStats } from '../composables/useStats'
import { ActivityFold, command, failed, sessionLabel, status, userLabel, type Item, type Run } from '../lib/activity'
import { absolute, clock, duration } from '../lib/format'
import DataTable from './DataTable.vue'
import Dialog from './Dialog.vue'
import EmptyState from './EmptyState.vue'
import FieldList from './FieldList.vue'
import FilterInput from './FilterInput.vue'
import Icon from './Icon.vue'
import LiveDot from './LiveDot.vue'
import type { Column, FieldRow } from './types'

const props = withDefaults(defineProps<{ sandboxId?: string; accentLive?: boolean; cluster?: ClusterDetail }>(), {
  sandboxId: '', accentLive: false,
})

type JournalItem = { kind: 'journal'; key: string; event: ClusterEvent; exit: number | null }
type FeedItem = Item | JournalItem

// useStats starts a daemon stream. ActivityTab remounts the feed on backend changes.
const sandboxes = props.cluster ? null : useStats().sandboxes
const fold = new ActivityFold(2000)
const version = ref(0)
const opened = ref(false)
const filter = ref('')
const pickSandbox = ref('')
const category = ref('')
const onlyFailed = ref(false)
const picked = ref<FeedItem | null>(null)

let queued = false
function bump() {
  if (queued) return
  queued = true
  requestAnimationFrame(() => {
    queued = false
    version.value++
  })
}

const url = computed(() => {
  if (props.cluster) return null
  const q = new URLSearchParams({ limit: '2000' })
  if (props.sandboxId) q.set('sandbox', props.sandboxId)
  return `/api/v1/stream/activity?${q.toString()}`
})
const { status: streamStatus, lastError } = useEventStream(
  url,
  {
    event: (d) => {
      if (fold.push(d as ProcessEvent)) bump()
    },
  },
  {
    onOpen: () => {
      // Held events are replayed on every connect.
      fold.clear()
      opened.value = true
      version.value++
    },
  },
)

const nameOf = (id: string) => sandboxes?.value.find((s) => s.id === id)?.name ?? id.slice(0, 8)

// The broker reports exits without an argv, duration or process identity.
function commandExit(event: ClusterEvent) {
  if (event.kind !== 'exec') return null
  const match = /^Command exited (0|[1-9]\d{0,2})$/.exec(event.message)
  return match && Number(match[1]) <= 255 ? Number(match[1]) : null
}

const items = computed<FeedItem[]>(() => {
  if (!props.cluster) {
    void version.value
    return [...fold.items].reverse()
  }
  // Timestamps have second precision. Preserve repeated events and keep the
  // selected row stable when a poll prepends new records.
  const occurrences = new Map<string, number>()
  return props.cluster.events.filter(event => event.kind !== 'network').map(event => {
    const id = JSON.stringify([event.at, event.kind, event.message])
    const occurrence = occurrences.get(id) ?? 0
    occurrences.set(id, occurrence + 1)
    return { kind: 'journal', key: id + occurrence, event, exit: commandExit(event) }
  })
})
const total = computed(() => items.value.length)
const categories = computed(() => {
  if (!props.cluster) return ['agent', 'shell', 'exec', 'system']
  const kinds = new Set<string>()
  if (category.value) kinds.add(category.value)
  for (const it of items.value) if (it.kind === 'journal') kinds.add(it.event.kind)
  return [...kinds].sort()
})
const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  return items.value.filter(it => {
    if (it.kind !== 'journal' && pickSandbox.value && it.sandbox !== pickSandbox.value) return false
    if (it.kind === 'lost') return 'lost'.includes(q)
    if (category.value && category.value !== (it.kind === 'journal' ? it.event.kind : it.session)) return false
    if (onlyFailed.value && !isFailure(it)) return false
    if (!q) return true
    if (it.kind === 'journal') return it.event.kind.toLowerCase().includes(q) || it.event.message.toLowerCase().includes(q)
    return command(it).toLowerCase().includes(q) || it.cwd.toLowerCase().includes(q) || nameOf(it.sandbox).toLowerCase().includes(q)
  })
})
function isFailure(it: Run | JournalItem) {
  return it.kind === 'journal' ? it.exit !== null && it.exit !== 0 : failed(it)
}
const filterLabel = computed(() => props.cluster ? 'Filter activity' : 'Filter commands')
const error = computed(() => props.cluster ? props.cluster.eventError : lastError.value)
const loading = computed(() => props.cluster
  ? props.cluster.loadingEvents && !props.cluster.events.length && !error.value
  : !opened.value)

const COLUMNS = computed<Column[]>(() => [
  { key: 'time', label: 'Time', width: '90px' },
  ...(props.sandboxId || props.cluster ? [] : [{ key: 'sandbox', label: 'Sandbox', width: '160px' }]),
  { key: 'session', label: props.cluster ? 'Event' : 'Session', width: '110px', wide: !props.cluster },
  ...(props.cluster ? [] : [{ key: 'user', label: 'User', width: '80px', wide: true }]),
  { key: 'exit', label: 'Exit', width: '80px' },
  ...(props.cluster ? [] : [{ key: 'took', label: 'Took', width: '80px', align: 'right' as const }]),
  { key: 'command', label: props.cluster ? 'Message' : 'Command' },
])

const when = (it: FeedItem) => it.kind === 'journal' ? new Date(it.event.at * 1000) : unixNanos(String(it.unixNanos))
const detail = computed<FieldRow[]>(() => {
  const it = picked.value
  if (!it) return []
  if (it.kind === 'journal') {
    return [
      { label: 'Sandbox', value: props.cluster?.box.name ?? '' },
      { label: 'When', value: absolute(when(it)) },
      { label: 'Event', value: it.event.kind },
      ...(it.exit === null ? [] : [{ label: 'Exit', value: String(it.exit) }]),
      { label: 'Message', value: it.event.message, mono: true },
    ]
  }
  if (it.kind === 'lost') {
    return [
      { label: 'Sandbox', value: nameOf(it.sandbox) },
      { label: 'When', value: absolute(when(it)) },
      { label: 'Events lost', value: String(it.count) },
      {
        label: 'Why',
        value: it.reason === 'kernel' ? 'the kernel audit backlog overflowed' : it.reason === 'buffer' ? "the guest's buffer overflowed before the host read it" : it.reason,
      },
    ]
  }
  const r: Run = it
  const ended = !r.ended
    ? 'still running'
    : r.ended.replaced
      ? `exec'd the next program after ${duration(r.ended.durationMs)}`
      : r.ended.signal
        ? `killed by ${status(r.ended)} after ${duration(r.ended.durationMs)}`
        : `exit ${r.ended.code} after ${duration(r.ended.durationMs)}`
  return [
    { label: 'Sandbox', value: nameOf(r.sandbox) },
    { label: 'Started', value: absolute(when(r)) },
    { label: 'Ended', value: ended },
    { label: 'Session', value: sessionLabel(r) },
    { label: 'User', value: userLabel(r.uid) },
    { label: 'Program', value: r.exe, mono: true },
    { label: 'Directory', value: r.cwd, mono: true },
    { label: 'PID / parent', value: `${r.pid} / ${r.ppid}`, mono: true },
    { label: 'Boot', value: r.bootId, mono: true },
    ...(r.omittedArgs ? [{ label: 'Omitted', value: `${r.omittedArgs} arguments left out to keep the event small` }] : []),
  ]
})
const pickedRun = computed(() => (picked.value?.kind === 'run' ? picked.value : null))
</script>

<template>
  <div class="feed">
    <div class="toolbar">
      <FilterInput v-model="filter" :placeholder="filterLabel" :label="filterLabel" />
      <label v-if="!sandboxId && !cluster" class="sel">
        <span class="sr-only">Sandbox</span>
        <select v-model="pickSandbox" class="select">
          <option value="">All sandboxes</option>
          <option v-for="s in sandboxes" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
      </label>
      <label class="sel">
        <span class="sr-only">{{ cluster ? 'Event kind' : 'Session' }}</span>
        <select v-model="category" class="select">
          <option value="">{{ cluster ? 'All events' : 'All sessions' }}</option>
          <option v-for="value in categories" :key="value" :value="value">{{ value }}</option>
        </select>
      </label>
      <label class="check" :title="cluster ? 'Show commands with nonzero exit codes.' : 'Excludes routine system iptables rule checks that exit 1. Clear to see all events.'">
        <input v-model="onlyFailed" type="checkbox" /> Failed only
      </label>
      <span class="spacer" />
      <span class="muted count num">{{ rows.length }} of {{ total }}</span>
      <button v-if="cluster" type="button" class="icon-btn" aria-label="Refresh events" :disabled="cluster.loadingEvents" @click="cluster.refreshEvents()">
        <Icon name="refresh" />
      </button>
      <LiveDot v-else :status="streamStatus" :accent="accentLive" />
    </div>
    <p v-if="error" class="danger-text small" role="alert">{{ error }}</p>
    <p v-if="cluster" class="muted small">The Kubernetes journal records command exits without arguments or output.</p>

    <DataTable
      :columns="COLUMNS"
      :rows="rows"
      :row-key="it => it.key"
      :loading="loading"
      :label="cluster ? 'Sandbox activity, latest first' : 'Programs run in sandboxes, latest first'"
      clickable
      :selected-key="picked?.key ?? null"
      @row-click="it => (picked = it)"
    >
      <template #cell-time="{ row }">
        <time class="mono small" :title="absolute(when(row))">{{ clock(when(row)) }}</time>
      </template>
      <template #cell-sandbox="{ row }"><span v-if="row.kind !== 'journal'" class="text">{{ nameOf(row.sandbox) }}</span></template>
      <template #cell-session="{ row }">
        <span v-if="row.kind === 'run'" class="mono small">{{ sessionLabel(row) }}</span>
        <span v-else-if="row.kind === 'journal'" class="mono small">{{ row.event.kind }}</span>
      </template>
      <template #cell-user="{ row }">
        <span v-if="row.kind === 'run'" class="small">{{ userLabel(row.uid) }}</span>
      </template>
      <template #cell-exit="{ row }">
        <template v-if="row.kind === 'run'">
          <span v-if="!row.ended" class="muted small">running</span>
          <span v-else class="mono small" :class="{ 'danger-text': isFailure(row), muted: row.ended.replaced }">{{ status(row.ended) }}</span>
        </template>
        <span v-else-if="row.kind === 'journal'" class="mono small" :class="{ 'danger-text': isFailure(row) }">{{ row.exit ?? '—' }}</span>
        <span v-else class="pill pill-danger">lost</span>
      </template>
      <template #cell-took="{ row }">
        <span v-if="row.kind === 'run' && row.ended" class="mono small">{{ duration(row.ended.durationMs) }}</span>
      </template>
      <template #cell-command="{ row }">
        <span v-if="row.kind === 'run'" class="mono cmd ellipsis" :title="command(row)">{{ command(row) }}</span>
        <span v-else-if="row.kind === 'journal'" class="mono small message">{{ row.event.message }}</span>
        <span v-else class="danger-text small">{{ row.count }} events lost ({{ row.reason }})</span>
      </template>
      <template #empty>
        <EmptyState v-if="total" icon="activity" title="Nothing matches" text="Try another filter." />
        <EmptyState v-else-if="!cluster" icon="activity" title="Nothing has run yet" text="Programs started in running sandboxes appear here as they happen." />
        <EmptyState v-else-if="!error" icon="activity" title="No recent activity" />
      </template>
    </DataTable>

    <Dialog :open="!!picked" :title="pickedRun ? 'Program' : cluster ? 'Event' : 'Events lost'" variant="drawer" :width="520" @close="picked = null">
      <template v-if="pickedRun">
        <pre class="argv-cmd">{{ command(pickedRun) }}</pre>
      </template>
      <FieldList :rows="detail" />
      <template v-if="pickedRun && pickedRun.argv.length">
        <h3 class="section-title args-title">Arguments</h3>
        <ol class="argv" start="0">
          <li v-for="(a, i) in pickedRun.argv" :key="i" class="mono">{{ a }}</li>
        </ol>
      </template>
    </Dialog>
  </div>
</template>

<style scoped>
.feed {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
  gap: var(--sp-3);
}
.toolbar {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
}
.sel .select {
  height: 32px;
  width: auto;
  min-width: 140px;
  font-size: var(--fs-sm);
}
.spacer {
  flex: 1;
}
.count,
.small {
  font-size: var(--fs-xs);
}
.text {
  color: var(--text);
}
.message {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
}
.cmd {
  display: block;
  max-width: 60vw;
  color: var(--text);
  font-size: var(--fs-xs);
}
.argv-cmd {
  margin: 0 0 var(--sp-5);
  padding: 12px;
  border: 1px solid var(--rule);
  border-radius: var(--radius);
  background: #000;
  font-family: var(--font-mono);
  font-size: var(--fs-sm);
  white-space: pre-wrap;
  word-break: break-all;
}
.args-title {
  margin: var(--sp-5) 0 var(--sp-2);
}
.argv {
  margin: 0;
  padding-left: 28px;
  font-size: var(--fs-sm);
  color: var(--text-2);
}
.argv li {
  word-break: break-all;
  padding: 2px 0;
}
.argv li::marker {
  color: var(--faint);
}
</style>
