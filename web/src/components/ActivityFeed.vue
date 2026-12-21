<script setup lang="ts">
import { computed, ref } from 'vue'
import { unixNanos } from '../api/proto'
import { useEventStream } from '../api/sse'
import type { ProcessEvent } from '../api/types'
import { useStats } from '../composables/useStats'
import { ActivityFold, command, failed, sessionLabel, status, userLabel, type Item, type Run } from '../lib/activity'
import { absolute, clock, duration } from '../lib/format'
import DataTable from './DataTable.vue'
import Dialog from './Dialog.vue'
import EmptyState from './EmptyState.vue'
import FieldList from './FieldList.vue'
import FilterInput from './FilterInput.vue'
import LiveDot from './LiveDot.vue'
import type { Column, FieldRow } from './types'

const props = withDefaults(defineProps<{ sandboxId?: string; accentLive?: boolean }>(), { sandboxId: '', accentLive: false })

const { sandboxes } = useStats()
const fold = new ActivityFold(2000)
const version = ref(0)
const opened = ref(false)
const filter = ref('')
const pickSandbox = ref('')
const session = ref('')
const onlyFailed = ref(false)
const picked = ref<Item | null>(null)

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

const nameOf = (id: string) => sandboxes.value.find((s) => s.id === id)?.name ?? id.slice(0, 8)

const rows = computed<Item[]>(() => {
  void version.value
  const q = filter.value.trim().toLowerCase()
  const out: Item[] = []
  const items = fold.items
  for (let i = items.length - 1; i >= 0; i--) {
    const it = items[i]
    if (!it) continue
    if (pickSandbox.value && it.sandbox !== pickSandbox.value) continue
    if (it.kind === 'run') {
      if (session.value && it.session !== session.value) continue
      if (onlyFailed.value && !failed(it)) continue
      if (q && !command(it).toLowerCase().includes(q) && !it.cwd.toLowerCase().includes(q) && !nameOf(it.sandbox).toLowerCase().includes(q))
        continue
    } else if (q && !'lost'.includes(q)) continue
    out.push(it)
  }
  return out
})
const total = computed(() => {
  void version.value
  return fold.items.length
})

const COLUMNS = computed<Column[]>(() => [
  { key: 'time', label: 'Time', width: '90px' },
  ...(props.sandboxId ? [] : [{ key: 'sandbox', label: 'Sandbox', width: '160px' }]),
  { key: 'session', label: 'Session', width: '110px', wide: true },
  { key: 'user', label: 'User', width: '80px', wide: true },
  { key: 'exit', label: 'Exit', width: '80px' },
  { key: 'took', label: 'Took', width: '80px', align: 'right' as const },
  { key: 'command', label: 'Command' },
])

const when = (it: Item) => unixNanos(String(it.unixNanos))
const detail = computed<FieldRow[]>(() => {
  const it = picked.value
  if (!it) return []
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
      <FilterInput v-model="filter" placeholder="Filter commands" label="Filter commands" />
      <label v-if="!sandboxId" class="sel">
        <span class="sr-only">Sandbox</span>
        <select v-model="pickSandbox" class="select">
          <option value="">All sandboxes</option>
          <option v-for="s in sandboxes" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
      </label>
      <label class="sel">
        <span class="sr-only">Session</span>
        <select v-model="session" class="select">
          <option value="">All sessions</option>
          <option value="agent">agent</option>
          <option value="shell">shell</option>
          <option value="exec">exec</option>
          <option value="system">system</option>
        </select>
      </label>
      <label class="check" title="Excludes routine system iptables rule checks that exit 1. Clear to see all events."><input v-model="onlyFailed" type="checkbox" /> Failed only</label>
      <span class="spacer" />
      <span class="muted count num">{{ rows.length }} of {{ total }}</span>
      <LiveDot :status="streamStatus" :accent="accentLive" />
    </div>
    <p v-if="lastError" class="danger-text small" role="alert">{{ lastError }}</p>

    <DataTable
      :columns="COLUMNS"
      :rows="rows"
      :row-key="(it: Item) => it.key"
      :loading="!opened"
      label="Programs run in sandboxes, latest first"
      clickable
      :selected-key="picked?.key ?? null"
      @row-click="(it: Item) => (picked = it)"
    >
      <template #cell-time="{ row }">
        <time class="mono small" :title="absolute(when(row))">{{ clock(when(row)) }}</time>
      </template>
      <template #cell-sandbox="{ row }"><span class="text">{{ nameOf(row.sandbox) }}</span></template>
      <template #cell-session="{ row }">
        <span v-if="row.kind === 'run'" class="mono small">{{ sessionLabel(row) }}</span>
      </template>
      <template #cell-user="{ row }">
        <span v-if="row.kind === 'run'" class="small">{{ userLabel(row.uid) }}</span>
      </template>
      <template #cell-exit="{ row }">
        <template v-if="row.kind === 'run'">
          <span v-if="!row.ended" class="muted small">running</span>
          <span v-else class="mono small" :class="{ 'danger-text': failed(row), muted: row.ended.replaced }">{{ status(row.ended) }}</span>
        </template>
        <span v-else class="pill pill-danger">lost</span>
      </template>
      <template #cell-took="{ row }">
        <span v-if="row.kind === 'run' && row.ended" class="mono small">{{ duration(row.ended.durationMs) }}</span>
      </template>
      <template #cell-command="{ row }">
        <span v-if="row.kind === 'run'" class="mono cmd ellipsis" :title="command(row)">{{ command(row) }}</span>
        <span v-else class="danger-text small">{{ row.count }} events lost ({{ row.reason }})</span>
      </template>
      <template #empty>
        <EmptyState
          icon="activity"
          :title="total ? 'Nothing matches' : 'Nothing has run yet'"
          :text="total ? 'Try another filter.' : 'Programs started in running sandboxes appear here as they happen.'"
        />
      </template>
    </DataTable>

    <Dialog :open="!!picked" :title="pickedRun ? 'Program' : 'Events lost'" variant="drawer" :width="520" @close="picked = null">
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
