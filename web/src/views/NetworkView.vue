<script setup lang="ts">
import { computed, ref, shallowRef, triggerRef } from 'vue'
import { rpc } from '../api/client'
import { num, unixMillis } from '../api/proto'
import { useEventStream } from '../api/sse'
import type { AddRulesRequest, AddRulesResponse, LogEntry, LogResponse } from '../api/types'
import DataTable from '../components/DataTable.vue'
import Dialog from '../components/Dialog.vue'
import EmptyState from '../components/EmptyState.vue'
import FieldList from '../components/FieldList.vue'
import FilterInput from '../components/FilterInput.vue'
import LiveDot from '../components/LiveDot.vue'
import PageHeader from '../components/PageHeader.vue'
import RelTime from '../components/RelTime.vue'
import type { Column, FieldRow } from '../components/types'
import { useAction } from '../composables/useAction'
import { confirm } from '../composables/useConfirm'
import { usePolicies } from '../composables/usePolicies'
import { useStats } from '../composables/useStats'
import { toast } from '../composables/useToasts'
import { absolute, bytes, duration } from '../lib/format'
import { destination, logKey, mergeEntries, ruleTarget, target } from '../lib/network'

// SandboxDetailView keys this view by ID so a switch also drops the old
// stream, connection drawer, filters and counts. The global route omits it.
const { sandboxId } = defineProps<{ sandboxId?: string }>()
const { sandboxes } = useStats()
const { named, refresh: refreshPolicies } = usePolicies()
const { run, isBusy } = useAction()

const rowsMap = shallowRef(new Map<string, LogEntry>())
const opened = ref(false)
const filter = ref('')
const verdict = ref<'all' | 'blocked' | 'allowed'>('all')
const pickSandbox = ref('')
const picked = ref<string | null>(null)

let queued = false
function flushSoon() {
  if (queued) return
  queued = true
  requestAnimationFrame(() => {
    queued = false
    triggerRef(rowsMap)
  })
}

const query = new URLSearchParams({ limit: '200' })
if (sandboxId) query.set('sandbox', sandboxId)
const inScope = (e: LogEntry) => !sandboxId || e.sandboxId === sandboxId
const { status, lastError } = useEventStream(`/api/v1/stream/network?${query}`, {
  snapshot: (d) => {
    // A (re)connect starts with the whole log: it replaces what is shown.
    const m = new Map<string, LogEntry>()
    mergeEntries(m, ((d as LogResponse).entries ?? []).filter(inScope))
    rowsMap.value = m
    opened.value = true
  },
  entry: (d) => {
    const entry = d as LogEntry
    if (!inScope(entry)) return
    mergeEntries(rowsMap.value, [entry])
    flushSoon()
  },
})

const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const out = [...rowsMap.value.values()].filter((e) => {
    if (verdict.value === 'blocked' && e.allowed) return false
    if (verdict.value === 'allowed' && !e.allowed) return false
    if (pickSandbox.value && e.sandboxId !== pickSandbox.value) return false
    if (!q) return true
    return [e.sandboxName, target(e), e.allowed ? 'allow' : 'block', e.rule, e.reason].some((f) => (f ?? '').toLowerCase().includes(q))
  })
  out.sort((a, b) => num(b.lastSeenMs) - num(a.lastSeenMs) || (a.host ?? '').localeCompare(b.host ?? ''))
  return out
})
const blockedCount = computed(() => [...rowsMap.value.values()].filter((e) => !e.allowed).length)

const COLUMNS: Column[] = [
  { key: 'seen', label: 'Seen', width: '90px' },
  { key: 'sandbox', label: 'Sandbox', width: '170px' },
  { key: 'verdict', label: 'Verdict', width: '90px' },
  { key: 'destination', label: 'Destination' },
  { key: 'hits', label: 'Hits', width: '70px', align: 'right' },
  { key: 'rule', label: 'Rule', wide: true },
  { key: 'actions', label: 'Actions', srOnly: true, width: '190px', align: 'right' },
]
const columns = sandboxId ? COLUMNS.filter(c => c.key !== 'sandbox') : COLUMNS

async function addRule(e: LogEntry, allow: boolean) {
  const resource = ruleTarget(e)
  if (!resource) {
    toast(`${target(e)} is not a plain host name or address; no rule made`, 'error')
    return
  }
  const sb = sandboxes.value.find((s) => s.id === e.sandboxId)
  if (!sb) {
    toast(`${e.sandboxName || e.sandboxId} is gone; no rule made`, 'error')
    return
  }
  // Actions in a VM's tab must never modify a policy shared with other VMs.
  const p = sandboxId ? undefined : named(sb.policy)
  const intoPolicy = p && !p.builtin ? (p.name ?? '') : ''
  const where = intoPolicy
    ? `into policy ${intoPolicy}${p?.sandboxes?.length ? ` (used by ${p.sandboxes.join(', ')})` : ''}`
    : `for ${sb.name} only, on top of its ${sb.policy || 'default'} policy`
  const ok = await confirm({
    title: allow ? 'Allow host?' : 'Block host?',
    message: `${allow ? 'Allow' : 'Block'} this destination ${where}. It applies to the next lookup and connection.`,
    detail: resource,
    confirmLabel: allow ? 'Allow host' : 'Block host',
    danger: !allow,
  })
  if (!ok) return
  const body: AddRulesRequest = { decision: allow ? 'DECISION_ALLOW' : 'DECISION_DENY', resources: [resource] }
  if (intoPolicy) body.policy = intoPolicy
  else body.sandbox = sb.id ?? ''
  const r = await run(`rule:${logKey(e)}`, () => rpc<AddRulesResponse>('Policies', 'AddRules', body), `${allow ? 'Allowed' : 'Blocked'} ${resource}`)
  if (r.ok) void refreshPolicies()
}

const pickedEntry = computed(() => (picked.value ? (rowsMap.value.get(picked.value) ?? null) : null))
const detail = computed<FieldRow[]>(() => {
  const e = pickedEntry.value
  if (!e) return []
  return [
    { label: 'Verdict', value: e.allowed ? 'allowed' : 'blocked' },
    { label: 'Sandbox', value: e.sandboxName || e.sandboxId || '' },
    { label: 'Host', value: e.host ?? '', mono: true },
    { label: 'Port', value: e.port ? String(e.port) : 'DNS lookup' },
    { label: 'TLS name', value: e.sni ?? '', mono: true },
    { label: 'Rule', value: e.rule ? `${e.rule}${e.ruleId ? ` (${e.ruleId})` : ''}` : 'none' },
    { label: 'Reason', value: e.reason ?? '' },
    { label: 'Hits', value: String(num(e.count)) },
    { label: 'First seen', value: absolute(unixMillis(e.firstSeenMs)) },
    { label: 'Last seen', value: absolute(unixMillis(e.lastSeenMs)) },
    { label: 'Sent / received', value: `${bytes(num(e.bytesUp))} / ${bytes(num(e.bytesDown))}` },
    { label: 'Time open', value: duration(num(e.durationMs)) },
    ...(e.secrets?.length ? [{ label: 'Secrets sent', value: e.secrets.join(', ') }] : []),
  ]
})
</script>

<template>
  <section class="view" :aria-labelledby="sandboxId ? 'tab-network' : 'net-title'">
    <PageHeader v-if="!sandboxId" heading-id="net-title" title="Network" subtitle="What sandboxes tried to reach, and what the egress policy decided.">
      <LiveDot :status="status" accent />
    </PageHeader>

    <div class="toolbar">
      <FilterInput v-model="filter" placeholder="Filter hosts, rules" label="Filter connections" />
      <div class="segmented" role="group" aria-label="Verdict">
        <button type="button" :aria-pressed="verdict === 'all'" @click="verdict = 'all'">All</button>
        <button type="button" :aria-pressed="verdict === 'blocked'" @click="verdict = 'blocked'">Blocked <span class="num muted">{{ blockedCount }}</span></button>
        <button type="button" :aria-pressed="verdict === 'allowed'" @click="verdict = 'allowed'">Allowed</button>
      </div>
      <label v-if="!sandboxId">
        <span class="sr-only">Sandbox</span>
        <select v-model="pickSandbox" class="select sel">
          <option value="">All sandboxes</option>
          <option v-for="s in sandboxes" :key="s.id" :value="s.id">{{ s.name }}</option>
        </select>
      </label>
      <span class="spacer" />
      <LiveDot v-if="sandboxId" :status="status" accent />
      <span class="muted count num">{{ rows.length }} of {{ rowsMap.size }}</span>
    </div>
    <p v-if="lastError" class="danger-text small" role="alert">{{ lastError }}</p>

    <DataTable
      :class="{ 'vm-network': sandboxId }"
      :columns="columns"
      :rows="rows"
      :row-key="logKey"
      :loading="!opened"
      label="Network decisions, most recent first"
      clickable
      :selected-key="picked"
      @row-click="(e: LogEntry) => (picked = logKey(e))"
    >
      <template #cell-seen="{ row }"><RelTime :at="unixMillis(row.lastSeenMs)" short /></template>
      <template #cell-sandbox="{ row }"><span class="text">{{ row.sandboxName || row.sandboxId }}</span></template>
      <template #cell-verdict="{ row }">
        <span v-if="row.allowed" class="verdict">allow</span>
        <span v-else class="verdict blocked">block</span>
      </template>
      <template #cell-destination="{ row }"><span class="mono text">{{ destination(row) }}</span></template>
      <template #cell-hits="{ row }">{{ num(row.count) }}</template>
      <template #cell-rule="{ row }"><span class="ellipsis rule" :title="row.rule || row.reason">{{ row.rule || row.reason || '—' }}</span></template>
      <template #cell-actions="{ row }">
        <div class="actions">
          <button v-if="!row.allowed" type="button" class="btn btn-sm" :disabled="isBusy(`rule:${logKey(row)}`)" @click="addRule(row, true)">Allow host</button>
          <button v-else type="button" class="btn btn-sm" :disabled="isBusy(`rule:${logKey(row)}`)" @click="addRule(row, false)">Block host</button>
        </div>
      </template>
      <template #empty>
        <EmptyState
          icon="network"
          :title="rowsMap.size ? 'Nothing matches' : 'No connections yet'"
          :text="rowsMap.size ? 'Try another filter.' : sandboxId
            ? 'DNS lookups and connections from this sandbox will appear here.'
            : 'DNS lookups and connections from all sandboxes will appear here.'"
        />
      </template>
    </DataTable>

    <Dialog :open="!!pickedEntry" title="Connection" variant="drawer" :width="480" @close="picked = null">
      <FieldList :rows="detail" />
      <div v-if="pickedEntry" class="drawer-actions">
        <button type="button" class="btn" @click="addRule(pickedEntry, true)">Allow host</button>
        <button type="button" class="btn btn-danger" @click="addRule(pickedEntry, false)">Block host</button>
      </div>
    </Dialog>
  </section>
</template>

<style scoped>
.view {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
.toolbar {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
  margin-bottom: var(--sp-3);
}
.sel {
  height: 32px;
  width: auto;
  min-width: 150px;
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
.verdict {
  font-size: var(--fs-xs);
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--muted);
}
.verdict.blocked {
  color: var(--red);
}
.rule {
  display: inline-block;
  max-width: 280px;
  vertical-align: middle;
}
.actions {
  display: flex;
  justify-content: flex-end;
}
.drawer-actions {
  display: flex;
  gap: var(--sp-2);
  margin-top: var(--sp-5);
}
.vm-network .mono {
  overflow-wrap: anywhere;
}
@media (max-width: 640px) {
  /* Keep Seen, Verdict and Destination. The drawer includes hits, rule and actions. */
  .vm-network :deep(tr > :nth-child(n + 4)) {
    display: none;
  }
  .vm-network :deep(th),
  .vm-network :deep(td) {
    padding-inline: 8px;
  }
  .vm-network :deep(th:nth-child(3)) {
    width: 100%;
  }
}
</style>
