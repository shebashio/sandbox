<script setup lang="ts">
import { computed, inject, onScopeDispose, ref, shallowRef, triggerRef, watch } from 'vue'
import { ApiError, rpc } from '../api/client'
import { validCluster, validId, type Cluster } from '../api/kubernetes'
import { num, unixMillis } from '../api/proto'
import { sessionEnded } from '../api/session'
import { useEventStream } from '../api/sse'
import { invalidTarget, remote } from '../api/target'
import type { AddRulesRequest, AddRulesResponse, LogEntry, LogResponse } from '../api/types'
import NetworkRules from './sandbox/NetworkRules.vue'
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
import type { ClusterDetail } from '../composables/useClusterDetail'
import { clusterDirectory } from '../composables/useClusters'
import { confirm, useConfirmState } from '../composables/useConfirm'
import { usePolicies } from '../composables/usePolicies'
import { useStats } from '../composables/useStats'
import { toast } from '../composables/useToasts'
import { absolute, bytes, duration } from '../lib/format'
import { clusterRuleTarget, destination, displayHost, logKey, mergeEntries, ruleTarget, target } from '../lib/network'

// SandboxDetail keys this view by ID so a switch also drops the old
// stream, connection drawer, filters and counts. The global route omits it.
type NetworkCluster = Cluster | Pick<ClusterDetail, 'name' | 'operator' | 'disabled' | 'box'>
const { sandboxId, cluster } = defineProps<{ sandboxId?: string; cluster?: NetworkCluster }>()
const directory = inject(clusterDirectory, null)
const streamScope = directory?.scope.value
const streamCluster = cluster?.name
const streamSandbox = sandboxId
const operator = computed(() => cluster && ('role' in cluster ? cluster.role === 'operator' : cluster.operator === true))
const localSandboxes = cluster ? undefined : useStats().sandboxes
const policies = cluster ? undefined : usePolicies()
const { run, isBusy } = useAction()
const { pending, answer } = useConfirmState()
let disposed = false
let editDialog: typeof pending.value = null
onScopeDispose(() => {
  disposed = true
  if (editDialog && pending.value === editDialog) answer(false)
})

const rowsMap = shallowRef(new Map<string, LogEntry>())
const sandboxes = computed(() => {
  if (localSandboxes) return localSandboxes.value
  const names = new Map<string, string>()
  for (const { sandboxId, sandboxName } of rowsMap.value.values()) {
    if (sandboxId) names.set(sandboxId, sandboxName || names.get(sandboxId) || sandboxId)
  }
  return Array.from(names, ([id, name]) => ({ id, name })).sort((a, b) => a.name.localeCompare(b.name))
})
const opened = ref(false)
const snapshotCurrent = ref(false)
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
if (cluster) query.set('cluster', cluster.name)
const inScope = (e: LogEntry) => !sandboxId || e.sandboxId === sandboxId
const { status, lastError } = useEventStream(`/api/v1/stream/network?${query}`, {
  snapshot: (d) => {
    // A (re)connect starts with the whole log: it replaces what is shown.
    const m = new Map<string, LogEntry>()
    mergeEntries(m, ((d as LogResponse).entries ?? []).filter(inScope))
    rowsMap.value = m
    opened.value = true
    snapshotCurrent.value = true
  },
  entry: (d) => {
    const entry = d as LogEntry
    if (!inScope(entry)) return
    mergeEntries(rowsMap.value, [entry])
    flushSoon()
  },
})
watch(status, state => {
  if (state === 'reconnecting' || state === 'closed') snapshotCurrent.value = false
}, { flush: 'sync' })

const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const out = [...rowsMap.value.values()].filter((e) => {
    if (verdict.value === 'blocked' && e.allowed) return false
    if (verdict.value === 'allowed' && !e.allowed) return false
    if (pickSandbox.value && e.sandboxId !== pickSandbox.value) return false
    if (!q) return true
    return [e.sandboxName, e.sandboxId, destination(e), e.host, e.allowed ? 'allow' : 'block', e.rule, e.ruleId, e.reason]
      .some((f) => (f ?? '').toLowerCase().includes(q))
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
const columns = computed(() => COLUMNS.filter(c => {
  if (c.key === 'sandbox') return !sandboxId
  if (c.key === 'actions') return !cluster || operator.value
  return true
}))

const rulesPanel = ref<InstanceType<typeof NetworkRules>>()
const verified = computed(() => {
  if (!cluster || remote || invalidTarget || sessionEnded.value || !validCluster(cluster.name) ||
      cluster.name !== streamCluster || sandboxId !== streamSandbox || (sandboxId && !validId(sandboxId))) return false
  if ('box' in cluster && cluster.box.id !== sandboxId) return false
  return !directory || (!!streamScope && directory.scope.value === streamScope && !directory.failure.value &&
    !!directory.clusters.value?.some(c => c.name === streamCluster && c.role === (operator.value ? 'operator' : 'viewer')))
})

// Policy reads and edits do not depend on a traffic snapshot. Historical log
// actions additionally require the selected event to still be current.
const ruleUnavailable = computed(() => {
  if (!cluster) return ''
  if (!operator.value) return 'Only cluster operators can change network rules.'
  if (!verified.value) return 'Cluster access changed. Reopen Network to edit rules.'
  if ('box' in cluster) {
    const { box } = cluster
    if (cluster.disabled) return 'The sandbox is busy or unverified.'
    if (box.state === 'retained') return 'Restore and start this sandbox to edit network rules.'
    if (box.saveMode !== 'disk') return 'Network edits require a sandbox with disk saves.'
    if (!['running', 'saved', 'stopped'].includes(box.state)) return 'The sandbox is unavailable for rule changes.'
  }
  return ''
})
const editUnavailable = computed(() => {
  if (!cluster) return ''
  if (ruleUnavailable.value) return ruleUnavailable.value
  if (rulesPanel.value?.writing) return 'Updating network rules…'
  if (!snapshotCurrent.value || lastError.value) return 'Waiting for a current network log.'
  return ''
})

function editableHost(e: LogEntry) {
  return validId(e.sandboxId ?? '') && inScope(e) ? clusterRuleTarget(e) : null
}

// The same override can appear on several historical DNS and TLS rows.
function ruleKey(e: LogEntry) {
  if (streamCluster && streamSandbox) return 'sandbox-rule'
  return cluster ? `rule:${e.sandboxId}:${target(e)}` : `rule:${logKey(e)}`
}

function currentTarget(e: LogEntry, host: string) {
  const current = rowsMap.value.get(logKey(e))
  return !disposed && cluster && !editUnavailable.value && current &&
    current.sandboxName === e.sandboxName && editableHost(current) === host
}

async function addRule(e: LogEntry, allow: boolean) {
  const resource = cluster ? editableHost(e) : ruleTarget(e)
  if (!resource) {
    if (!cluster) toast(`${target(e)} is not a plain host name or address; no rule made`, 'error')
    return
  }
  const body: AddRulesRequest = { decision: allow ? 'DECISION_ALLOW' : 'DECISION_DENY', resources: [resource] }
  const verb = allow ? 'Allow' : 'Block'
  let message: string
  if (cluster) {
    if (!currentTarget(e, resource)) return
    body.sandbox = e.sandboxId
    message = `${verb} HTTPS (port 443) for ${e.sandboxName || e.sandboxId} only on ${streamCluster}? This replaces any previous override for this exact host. Past verdicts stay unchanged.`
  } else {
    const sb = localSandboxes?.value.find((s) => s.id === e.sandboxId)
    if (!sb) {
      toast(`${e.sandboxName || e.sandboxId} is gone; no rule made`, 'error')
      return
    }
    // Actions in a VM's tab must never modify a policy shared with other VMs.
    const p = sandboxId ? undefined : policies?.named(sb.policy)
    const intoPolicy = p && !p.builtin ? (p.name ?? '') : ''
    const where = intoPolicy
      ? `into policy ${intoPolicy}${p?.sandboxes?.length ? ` (used by ${p.sandboxes.join(', ')})` : ''}`
      : `for ${sb.name} only, on top of its ${sb.policy || 'default'} policy`
    if (intoPolicy) body.policy = intoPolicy
    else body.sandbox = sb.id ?? ''
    message = `${verb} this destination ${where}. It applies to the next lookup and connection.`
  }
  const decision = confirm({
    title: `${verb} host?`,
    message,
    detail: resource,
    confirmLabel: `${verb} host`,
    danger: !allow,
  })
  editDialog = pending.value
  const confirmed = await decision
  if (!confirmed || disposed) return
  // A modal drawer hides the result toast, including any gateway error.
  if (streamCluster) picked.value = null
  if (streamCluster && !currentTarget(e, resource)) {
    toast('The network entry or your access changed. No rule was saved.', 'error')
    return
  }
  const opts = streamCluster ? { query: { cluster: streamCluster } } : undefined
  const success = streamCluster
    ? `${verb} override saved for ${resource}:443 on ${e.sandboxName || e.sandboxId} (${streamCluster})`
    : `${allow ? 'Allowed' : 'Blocked'} ${resource}`
  const r = await run(ruleKey(e), async () => {
    try {
      return await rpc<AddRulesResponse>('Policies', 'AddRules', body, opts)
    } catch (error) {
      if (streamCluster && !disposed && error instanceof ApiError && [403, 404].includes(error.status)) void directory?.refresh()
      throw error
    }
  }, success)
  if (r.ok) void policies?.refresh()
  if (!disposed) rulesPanel.value?.refresh()
}

const pickedEntry = computed(() => (picked.value ? (rowsMap.value.get(picked.value) ?? null) : null))
// A row can age out of a snapshot and recur later. Keep its drawer closed.
watch(pickedEntry, entry => {
  if (!entry) picked.value = null
})
const detail = computed<FieldRow[]>(() => {
  const e = pickedEntry.value
  if (!e) return []
  return [
    { label: 'Verdict', value: e.allowed ? 'allowed' : 'blocked' },
    { label: 'Sandbox', value: e.sandboxName || e.sandboxId || '' },
    { label: 'Host', value: displayHost(e), mono: true },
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
      <slot />
      <LiveDot :status="status" accent />
    </PageHeader>

    <NetworkRules v-if="cluster && 'box' in cluster && sandboxId && verified"
      ref="rulesPanel" :cluster="cluster" :unavailable="ruleUnavailable" :busy="isBusy('sandbox-rule')"
      @reauthorize="directory?.refresh()" />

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
    <p v-if="cluster" class="notice muted small" role="status">
      Verdicts show past requests.
      {{ editUnavailable || 'Overrides apply to one sandbox and one exact public host over HTTPS (port 443).' }}
    </p>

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
        <div v-if="!cluster || editableHost(row)" class="actions">
          <button type="button" class="btn btn-sm" :disabled="!!editUnavailable || isBusy(ruleKey(row))"
            @click="addRule(row, !row.allowed)">{{ row.allowed ? 'Block host' : 'Allow host' }}</button>
        </div>
        <span v-else class="muted small">Read only</span>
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
      <p v-if="cluster && pickedEntry" class="notice muted small">
        {{ editUnavailable || (editableHost(pickedEntry)
          ? 'This verdict records past traffic. Changing the HTTPS override leaves this history intact.'
          : 'Read only. Overrides require a sandbox ID and an exact public DNS name from a DNS lookup or HTTPS connection on port 443.') }}
      </p>
      <div v-if="pickedEntry && (!cluster || (operator && editableHost(pickedEntry)))" class="drawer-actions">
        <button type="button" class="btn" :disabled="!!editUnavailable || isBusy(ruleKey(pickedEntry))" @click="addRule(pickedEntry, true)">Allow host</button>
        <button type="button" class="btn btn-danger" :disabled="!!editUnavailable || isBusy(ruleKey(pickedEntry))" @click="addRule(pickedEntry, false)">Block host</button>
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
.notice {
  margin-bottom: var(--sp-3);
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
