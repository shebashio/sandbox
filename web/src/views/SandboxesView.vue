<script setup lang="ts">
import { clusterSandboxLocation } from '../composables/useNavigation'
import { computed, ref, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { remote } from '../api/target'
import type { Workspace } from '../composables/useClusterTargets'
import { saveLabel } from '../composables/useClusterWorkspace'
import Dialog from '../components/Dialog.vue'
import InventoryActions from '../components/InventoryActions.vue'
import InventoryLink from '../components/InventoryLink.vue'
import KubernetesCreateDialog from '../components/KubernetesCreateDialog.vue'
import { num, unixSeconds } from '../api/proto'
import type { ListRequest, PublishedPort, Sandbox, State } from '../api/types'
import BulkActions from '../components/BulkActions.vue'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import FleetQuery from '../components/FleetQuery.vue'
import FleetSummary from '../components/FleetSummary.vue'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import NewSandboxDialog from '../components/NewSandboxDialog.vue'
import PageHeader from '../components/PageHeader.vue'
import RelTime from '../components/RelTime.vue'
import Sparkline from '../components/Sparkline.vue'
import StateBadge from '../components/StateBadge.vue'
import type { Column } from '../components/types'
import { useSandboxInventory, type InventoryRow } from '../composables/useSandboxInventory'
import { creation } from '../composables/useSandboxCreation'
import { bytes, mib, percent } from '../lib/format'

const router = useRouter()
const route = useRoute()
const {
  standalone, currentLabel, hosts, fleet, directory, clusters, combined, stats, rows: sandboxes, loaded,
  pending, lifecycle, disabled, change, remove,
} = useSandboxInventory()
const { usage, history, lastError, status } = stats ?? {}
const { failure: fleetError } = fleet
const { failure: directoryError } = directory
const targets = computed(() => [
  ...standalone.value ? [] : [{ key: 'current', label: currentLabel.value }],
  ...hosts.value.map(h => ({ key: h.base, label: 'SSH · ' + h.name })),
  ...clusters.value.map(c => ({ key: 'kubernetes:' + c.cluster.name, label: 'Kubernetes · ' + c.cluster.name })),
])
const target = ref('')
const filter = ref('')
const picking = ref(false)
const creating = ref(false)
const destination = shallowRef<Workspace>()
watch(clusters, list => {
  if (destination.value && !list.includes(destination.value)) destination.value = undefined
})
// Only the prevalidated remote document may consume the SSH creation link.
if (remote && route.query.new === '1' && !standalone.value) {
  creating.value = true
  void router.replace({ path: '/' })
}
const canCreate = computed(() => !standalone.value || clusters.value.some(c => c.operator))
function newSandbox() {
  if (combined.value || directory.loading.value || fleet.busy.value || fleetError.value || directoryError.value) picking.value = true
  else if (!standalone.value) creating.value = true
}
function chooseCluster(c: Workspace) {
  if (!c.inventory || c.locked || c.full) return
  c.submitError = ''
  picking.value = false
  destination.value = c
}
const layout = ref('grid')
try {
  if (sessionStorage.getItem('sbx.layout') === 'list') layout.value = 'list'
} catch {
  // Browser storage is optional in restricted sessions.
}
function setLayout(value: string) {
  layout.value = value
  try { sessionStorage.setItem('sbx.layout', value) } catch { /* Keep the in-memory choice. */ }
}
const state = ref('')
const states = computed(() => [
  'Running', 'Stopped', 'Starting', 'Stopping',
  ...standalone.value ? [] : ['Created', 'Error'],
  ...clusters.value.length ? ['Creating', 'Saving', 'Saved', 'Resuming', 'Failed', 'Retained', 'Removing', 'Restoring'] : [],
])
const hostState = computed(() => ['Running', 'Stopped', 'Created', 'Starting', 'Stopping', 'Error']
  .some(label => state.value === 'STATE_' + label.toUpperCase()))
const template = ref('')
const policy = ref('')
const sharing = ref(false)
const query = computed<ListRequest>(() => ({
  search: filter.value.trim() || undefined,
  state: hostState.value ? state.value as State : undefined,
  template: template.value || undefined,
  policy: policy.value || undefined,
}))
const filtered = computed(() => !!target.value || !!state.value || Object.values(query.value).some(Boolean))
function choices(field: 'template' | 'policy', selected: string) {
  const values = sandboxes.value.map((s) => s[field] || '')
  return [...new Set([...values, selected].filter(Boolean))].sort()
}
const templates = computed(() => choices('template', template.value))
const policies = computed(() => choices('policy', policy.value))
const order = ref('name')
function clearFilters() {
  target.value = ''
  filter.value = ''
  state.value = ''
  template.value = ''
  policy.value = ''
}

const COLUMNS: Column[] = [
  { key: 'name', label: 'Name' },
  { key: 'state', label: 'State', width: '120px' },
  { key: 'template', label: 'Agent', width: '90px' },
  { key: 'cpus', label: 'CPUs', align: 'right', width: '60px', wide: true },
  { key: 'cpu', label: 'CPU', width: '140px' },
  { key: 'memory', label: 'Memory', width: '150px' },
  { key: 'ports', label: 'Ports', wide: true },
  { key: 'policy', label: 'Policy', wide: true },
  { key: 'workspace', label: 'Workspace', wide: true },
  { key: 'age', label: 'Age', width: '70px' },
  { key: 'actions', label: 'Actions', srOnly: true, width: '120px', align: 'right' },
]

const columns = computed(() => standalone.value
  ? COLUMNS.filter(c => !['cpus', 'cpu', 'memory', 'ports'].includes(c.key)) : COLUMNS)
const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const matches = sandboxes.value.filter((s) => {
    if (target.value && s.target !== target.value) return false
    if (template.value && s.template !== template.value) return false
    if (policy.value && s.policy !== policy.value) return false
    if (state.value && s.stateKey !== state.value) return false
    return !q || [s.name, s.label, s.stateKey.replace('STATE_', ''), s.template, s.policy, s.workspace, s.id,
      s.kind === 'cluster' ? saveLabel(s.guest) : '', ...(s.ports ?? []).map(port)]
      .some((f) => f?.toLowerCase().includes(q))
  })
  matches.sort((a, b) => (a.name ?? '').localeCompare(b.name ?? '') || a.key.localeCompare(b.key))
  if (order.value === 'new') matches.sort((a, b) => num(b.createdAtUnix) - num(a.createdAtUnix))
  if (order.value === 'running') matches.sort((a, b) => Number(isRunning(b)) - Number(isRunning(a)))
  return matches
})

const selected = ref<string[]>([])
const bulkPending = ref(false)
const bulkRows = computed(() => rows.value.filter(row => row.kind === 'current'))
watch(bulkRows, visible => {
  selected.value = selected.value.filter(id => visible.some(row => row.id === id))
})

const port = (p: PublishedPort) => `${p.boundPort || p.hostPort || '·'}→${p.sandboxPort ?? 0}`
const shortPath = (p: string | undefined) => {
  if (!p) return '—'
  const parts = p.split('/').filter(Boolean)
  return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : p
}
const isRunning = (s: InventoryRow) => s.stateKey === 'STATE_RUNNING'
const running = computed(() => sandboxes.value.filter(isRunning).length)
function rowData(row: InventoryRow) {
  return {
    'data-target': row.target,
    'data-sandbox-id': row.id,
    'data-testid': row.kind === 'cluster' ? 'kube-sandbox' : undefined,
    'data-cluster': row.kind === 'cluster' ? row.workspaceApi.cluster.name : undefined,
    'data-state': row.kind === 'cluster' ? row.guest.state : row.state,
    'data-operation-id': row.kind === 'cluster' ? row.operation?.id : undefined,
  }
}
function open(row: InventoryRow) {
  if (row.kind === 'ssh') window.location.assign(row.href)
  else if (row.kind === 'cluster') {
    void router.push(clusterSandboxLocation(row.workspaceApi.cluster.name, row.id))
  } else void router.push({ name: 'sandbox', params: { name: row.name ?? row.id ?? '' } })
}
function onCreated(s: Sandbox) {
  clearFilters()
  creating.value = false
  void router.push({ name: 'sandbox', params: { name: s.name ?? s.id ?? '' } })
}
</script>

<template>
  <section class="view" aria-labelledby="sandboxes-title">
    <PageHeader heading-id="sandboxes-title" title="Sandboxes">
      <button v-if="!standalone && (!target || target === 'current') && (!state || hostState)" class="btn" @click="sharing = true">
        <Icon name="terminal" /> {{ combined ? currentLabel + ' CLI & API' : 'CLI & API' }}
      </button>
      <button v-if="canCreate" type="button" class="btn btn-primary" data-testid="new-sandbox"
        :disabled="!combined && !!creation" @click="newSandbox">
        <Icon name="plus" :size="15" /> New sandbox
      </button>
    </PageHeader>

    <p v-if="!standalone && lastError && status !== 'open'" class="banner" role="alert">
      <Icon name="alert" :size="15" /> {{ currentLabel }} live updates interrupted. {{ lastError }} Reconnecting…
    </p>
    <p v-if="fleetError" class="banner" role="alert">
      Host inventory unavailable. {{ fleetError }} {{ fleet.updated.value ? 'Showing the previous snapshot.' : '' }}
      <button class="btn btn-sm" @click="fleet.refresh()">Retry</button>
    </p>
    <template v-for="host in fleet.hosts.value" :key="host.base">
      <p v-if="host.error" class="banner" role="status">{{ host.name }} · {{ host.error }}</p>
    </template>
    <p v-if="directoryError" class="banner" role="alert">
      Could not verify cluster access. {{ directoryError }}
      <button class="btn btn-sm" @click="directory.refresh()">Retry</button>
    </p>
    <template v-for="c in clusters" :key="c.cluster.name">
      <p v-if="c.failure" class="banner" role="alert">
        {{ c.cluster.name }} · {{ c.failure }} Reconnecting… {{ c.inventory ? 'Showing the last known state.' : '' }}
        <button class="btn btn-sm" @click="c.refresh()">Retry</button>
      </p>
      <p v-else-if="!c.inventory" class="muted" role="status">Loading {{ c.cluster.name }}…</p>
      <p v-if="c.submitError && destination !== c" class="banner" role="alert">
        {{ c.cluster.name }} · {{ c.submitError }}
        <template v-if="c.uncertain">
          The request may have been accepted.
          <button class="btn btn-sm" data-testid="kube-retry" :disabled="c.unavailable" @click="c.retry()">Retry with same ID</button>
        </template>
        <button class="btn btn-sm" @click="c.uncertain = undefined; c.submitError = ''">Dismiss</button>
      </p>
      <p v-for="op in c.operations.filter(o => !c.sandboxes.some(s => s.id === o.sandboxId) && o.state !== 'succeeded')"
        :key="op.id" role="status">{{ c.cluster.name }} · {{ op.action }} · {{ op.message || op.state }}</p>
    </template>

    <BulkActions v-if="!standalone" v-model:selected="selected" v-model:pending="bulkPending" :rows="bulkRows" />
    <FleetSummary v-if="(!combined || target === 'current') && stats?.loaded.value && stats.sandboxes.value.length" />
    <div v-if="combined" class="targets" aria-label="Targets">
      <strong class="num">{{ running }} of {{ sandboxes.length }} running</strong>
      <RouterLink v-for="c in clusters" :key="c.cluster.name" :to="{ name: 'kubernetes', query: { cluster: c.cluster.name } }">
        <Icon name="cluster" /> {{ c.cluster.name }} · {{ c.operator ? 'Operator' : 'Viewer' }}
        <span v-if="c.inventory">{{ c.capacityLabel }}</span>
        <Icon name="chevron" :size="13" />
      </RouterLink>
    </div>
    <EmptyState v-if="loaded && !sandboxes.length && !standalone && creation" icon="sandboxes" title="Setting up your first sandbox"
      text="The sandbox will appear here after the host creates it." />
    <EmptyState v-else-if="loaded && !sandboxes.length" icon="sandboxes"
      :title="standalone && !clusters.length ? 'No Kubernetes clusters available' : 'No sandboxes yet'"
      :text="!canCreate ? 'Ask your administrator for operator access.' : combined ? 'Choose a target to create a sandbox.' : 'Choose an agent, a workspace and a network policy to launch an isolated microVM.'">
      <button v-if="canCreate" class="btn" @click="newSandbox"><Icon name="plus" /> New sandbox</button>
    </EmptyState>
    <template v-else>
      <div class="tools">
        <FilterInput v-model="filter" placeholder="Search sandboxes…" label="Search sandboxes" />
        <select v-if="combined || target" v-model="target" class="select" aria-label="Filter by target">
          <option value="">All targets</option>
          <option v-if="target && !targets.some(t => t.key === target)" :value="target" disabled>Target unavailable</option>
          <option v-for="t in targets" :key="t.key" :value="t.key">{{ t.label }}</option>
        </select>
        <select v-model="state" class="select" aria-label="Filter by state">
          <option value="">All states</option>
          <option v-for="label in states" :key="label"
            :value="'STATE_' + label.toUpperCase()">{{ label }}</option>
        </select>
        <select v-model="template" class="select" aria-label="Filter by template">
          <option value="">All templates</option>
          <option v-for="name in templates" :key="name" :value="name">{{ name }}</option>
        </select>
        <select v-model="policy" class="select" aria-label="Filter by policy">
          <option value="">All policies</option>
          <option v-for="name in policies" :key="name" :value="name">{{ name }}</option>
        </select>
        <select v-model="order" class="select" aria-label="Sort by">
          <option value="name">Name A–Z</option>
          <option value="new">Newest first</option>
          <option value="running">Running first</option>
        </select>
        <div class="switch" role="group" aria-label="View">
          <button v-for="item in (['grid','list'] as const)" :key="item" class="icon-btn"
            :aria-pressed="layout === item" :aria-label="item + ' view'" @click="setLayout(item)">
            <Icon :name="item" :size="16" />
          </button>
        </div>
      </div>
      <div v-if="filtered && rows.length" class="results">
        <span role="status">{{ rows.length }} of {{ sandboxes.length }} sandboxes</span>
        <button class="btn btn-sm" @click="clearFilters">Clear filters</button>
      </div>
      <EmptyState v-if="loaded && !rows.length" icon="search" title="No matching sandboxes">
        <button class="btn" @click="clearFilters">Clear filters</button>
      </EmptyState>
      <div v-else-if="layout === 'grid' && loaded" class="grid" aria-label="Sandbox cards">
        <article v-for="row in rows" :key="row.key" class="machine"
          v-bind="rowData(row)" :aria-label="row.name + ' on ' + row.label">
          <header>
            <input v-if="row.kind === 'current' && row.id" v-model="selected" type="checkbox" :value="row.id" :aria-label="'Select ' + (row.name || row.id)"
              :disabled="bulkPending || (selected.length >= 25 && !selected.includes(row.id))" @click.stop @keydown.stop />
            <span class="cube" :data-agent="row.template"><Icon :name="row.kind === 'cluster' ? 'cluster' : 'sandboxes'" :size="23" /></span>
            <div class="identity">
              <h2 class="ellipsis"><InventoryLink :title="row.name" :row="row">{{ row.name || row.id }}</InventoryLink></h2>
              <span v-if="combined" class="origin ellipsis" :title="row.label">{{ row.label }}</span>
              <span v-else class="muted agent">{{ row.template || '—' }}</span>
            </div>
            <StateBadge :state="row.state" :cluster-state="row.kind === 'cluster' ? row.guest.state : undefined" :busy="pending(row)" />
          </header>
          <p v-if="row.error" class="err">{{ row.error }}</p>
          <div v-if="row.kind === 'cluster'" class="resources">
            <span><Icon name="layers" /> {{ row.template }}</span>
            <span><Icon name="policies" /> {{ row.policy }}</span>
            <span v-if="row.guest.saveMode">{{ saveLabel(row.guest) }}</span>
          </div>
          <div v-else class="resources">
            <span v-if="combined" class="ellipsis">{{ row.template }}</span>
            <span><Icon name="system" /> {{ row.cpus || '—' }} vCPU</span>
            <span><Icon name="layers" /> {{ mib(num(row.memoryMib)) }}</span>
            <span class="ellipsis"><Icon name="policies" /> {{ row.policy || 'default' }}</span>
          </div>
          <div v-if="row.kind === 'cluster'" class="readout" role="status" data-testid="kube-progress">{{ row.progress }}</div>
          <div v-else-if="row.kind === 'ssh'" class="readout">Open host for live metrics</div>
          <div v-else class="readout">
            <template v-if="isRunning(row)">
              CPU {{ percent(usage?.get(row.id ?? '')?.cpuPct) }}
              <Sparkline :values="history?.get(row.id ?? '') ?? []" />
              <span v-if="usage?.has(row.id ?? '')">{{ bytes(usage?.get(row.id ?? '')?.memUsed ?? 0) }} used</span>
            </template>
            <span v-else class="ellipsis" :title="row.workspace">{{ shortPath(row.workspace) }}</span>
          </div>
          <footer>
            <RelTime :at="unixSeconds(row.createdAtUnix)" />
            <InventoryActions :row="row" :available="lifecycle(row)" :disabled="disabled(row)"
              @change="change(row, $event)" @remove="row.kind === 'current' && remove?.(row)" />
          </footer>
        </article>
      </div>
      <DataTable
        v-else
        :columns="columns"
        :rows="rows"
        :row-key="s => s.key"
        :row-data="rowData"
        :loading="!loaded"
        label="Sandboxes"
        clickable
        @row-click="open"
      >
        <template #cell-name="{ row }">
          <input v-if="row.kind === 'current' && row.id" v-model="selected" type="checkbox" :value="row.id" :aria-label="'Select ' + (row.name || row.id)"
            :disabled="bulkPending || (selected.length >= 25 && !selected.includes(row.id))" @click.stop @keydown.stop />
          <span class="name">{{ row.name }}</span>
          <span v-if="combined" class="origin">{{ row.label }}</span>
          <span v-if="row.kind === 'cluster'" class="progress" role="status" data-testid="kube-progress">{{ row.progress }}</span>
          <span v-if="row.error" class="err ellipsis" :title="row.error">{{ row.error }}</span>
        </template>
        <template #cell-state="{ row }">
          <StateBadge :state="row.state" :cluster-state="row.kind === 'cluster' ? row.guest.state : undefined" :busy="pending(row)" />
          <span v-if="row.kind === 'cluster' && row.guest.saveMode" class="origin">{{ saveLabel(row.guest) }}</span>
        </template>
        <template #cell-template="{ row }">
          {{ row.template || '—' }}
          <span v-if="row.kind === 'cluster' && row.guest.policy" class="origin compact-policy">{{ row.policy }}</span>
        </template>
        <template #cell-cpus="{ row }">{{ row.cpus || '—' }}</template>
        <template #cell-cpu="{ row }">
          <div v-if="row.kind === 'current' && isRunning(row)" class="cpu">
            <Sparkline :values="(history?.get(row.id ?? '') ?? []).slice(-30)" :capacity="30" />
            <span class="num pct">{{ percent(usage?.get(row.id ?? '')?.cpuPct) }}</span>
          </div>
          <span v-else class="muted">—</span>
        </template>
        <template #cell-memory="{ row }">
          <span v-if="row.kind === 'current' && usage?.get(row.id ?? '')" class="num nowrap">
            {{ bytes(usage?.get(row.id ?? '')?.memUsed ?? 0) }}
            <span class="muted">/ {{ bytes(usage?.get(row.id ?? '')?.memTotal ?? 0) }}</span>
          </span>
          <span v-else class="muted num">{{ row.memoryMib ? mib(num(row.memoryMib)) : '—' }}</span>
        </template>
        <template #cell-ports="{ row }">
          <span v-if="row.ports?.length" class="mono ports">{{ row.ports.map(port).join(' ') }}</span>
          <span v-else class="muted">—</span>
        </template>
        <template #cell-policy="{ row }">{{ row.policy || 'default' }}</template>
        <template #cell-workspace="{ row }">
          <span class="mono ellipsis ws" :title="row.workspace">{{ shortPath(row.workspace) }}</span>
        </template>
        <template #cell-age="{ row }"><RelTime :at="unixSeconds(row.createdAtUnix)" short /></template>
        <template #cell-actions="{ row }">
          <div class="actions">
            <InventoryActions :row="row" compact :available="lifecycle(row)" :disabled="disabled(row)"
              @change="change(row, $event)" @remove="row.kind === 'current' && remove?.(row)" />
          </div>
        </template>
      </DataTable>
    </template>

    <Dialog :open="picking" title="New sandbox" description="Choose where to run this sandbox." @close="picking = false">
      <div class="picker">
        <button v-if="!standalone" class="btn" data-target="current" :disabled="!!creation" @click="picking = false; creating = true">
          <Icon name="sandboxes" /> {{ currentLabel }} <span>{{ creation ? 'Creating…' : 'Choose agent and policy' }}</span>
        </button>
        <template v-for="host in hosts" :key="host.base">
          <button v-if="host.error || fleetError" disabled class="btn">SSH · {{ host.name }} <span>Unavailable</span></button>
          <a v-else class="btn" :href="host.base + '?new=1'" :data-target="host.base">
            <Icon name="system" /> SSH · {{ host.name }} <span>Open host</span>
          </a>
        </template>
        <button v-for="c in clusters" :key="c.cluster.name" class="btn" :data-target="'kubernetes:' + c.cluster.name"
          data-testid="kube-target" :data-cluster="c.cluster.name"
          :disabled="!c.inventory || c.locked || c.full" @click="chooseCluster(c)">
          <Icon name="cluster" /> Kubernetes · {{ c.cluster.name }}
          <span v-if="c.operator && !c.locked && c.inventory?.available !== undefined">{{ c.capacityLabel }}</span>
          <span v-else>{{ !c.operator ? 'Viewer' : c.full ? 'At capacity' : c.locked ? 'Unavailable' : !c.inventory ? 'Loading…' : c.inventory.templates ? 'Choose template' : c.inventory.template }}</span>
        </button>
        <p v-if="directory.loading.value || fleet.busy.value" role="status">Checking targets…</p>
      </div>
    </Dialog>
    <KubernetesCreateDialog v-if="destination" :workspace="destination" @close="destination = undefined" @created="clearFilters" />
    <FleetQuery v-if="!standalone" :open="sharing" :query="query" @close="sharing = false" />
    <NewSandboxDialog v-if="!standalone" :open="creating" @close="creating = false" @created="onCreated" />
  </section>
</template>

<style scoped>
.view {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
.view > :not(.table-wrap) { flex-shrink:0 }
.name {
  white-space: nowrap;
  display: block;
  color: var(--text);
  font-weight: 600;
}
.err {
  display: block;
  max-width: 280px;
  color: var(--red);
  font-size: var(--fs-xs);
}
.cpu {
  display: flex;
  align-items: center;
  gap: 10px;
}
.pct {
  min-width: 34px;
  text-align: right;
  color: var(--text);
}
.ports {
  font-size: var(--fs-xs);
}
.ws {
  display: inline-block;
  max-width: 220px;
  vertical-align: middle;
  font-size: var(--fs-xs);
}
.actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 2px;
}
.banner {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: var(--sp-4);
  flex-wrap:wrap; overflow-wrap:anywhere;
  padding: 8px 12px;
  border: 1px solid rgba(232, 180, 90, 0.4);
  border-radius: var(--radius);
  color: var(--amber);
  font-size: var(--fs-sm);
}
.tools, .switch, header, footer, .resources, .resources span, .readout {
  display:flex;
  align-items:center;
  gap:10px;
}
.tools { margin-bottom:18px; flex-wrap:wrap }
.results { display:flex; align-items:center; gap:12px; color:var(--muted); margin-bottom:16px }
.tools .filter { flex:1; min-width:170px; max-width:380px; margin-right:auto }
.tools :deep(.input), .tools select { height:38px; border-color:var(--rule) }
.tools select { width:auto; max-width:155px; cursor:pointer }
.switch { padding:3px; border:1px solid var(--rule); border-radius:9px; gap:2px; background:var(--panel) }
.switch button { height:30px; width:34px }
.switch [aria-pressed=true] { background:#303945; color:white }
.targets, .targets a { display:flex; align-items:center; gap:8px; flex-wrap:wrap }
.targets { margin-bottom:20px; gap:12px 20px; font-size:var(--fs-sm) }
.targets a { color:var(--text-2); text-decoration:none; overflow-wrap:anywhere }
.targets a:hover { color:var(--green) }
.targets span, .origin { color:var(--muted) }
.origin, .progress { display:block; font-size:var(--fs-xs); margin-top:3px }
@media (min-width:1101px) { .compact-policy { display:none } }
.machine[data-state=retained] .readout, tr[data-state=retained] .progress { color:var(--text-2) }
.progress { min-width:140px; max-width:28ch; overflow-wrap:anywhere }
.readout { overflow-wrap:anywhere; padding-block:8px }
.picker { display:grid; gap:8px }
.picker .btn { justify-content:flex-start; text-decoration:none; height:auto; min-height:52px; white-space:normal; text-align:left; overflow-wrap:anywhere; flex-wrap:wrap }
.picker span { margin-left:auto; font-weight:400; color:var(--muted); font-size:var(--fs-sm) }
.grid {
  display:grid;
  grid-template-columns:repeat(auto-fill,minmax(min(335px,100%),1fr));
  gap:16px;
}
.machine {
  background:var(--panel);
  border:1px solid var(--rule);
  border-radius:var(--radius-lg);
  padding:20px 20px 0;
  display:flex;
  flex-direction:column;
  min-width:0;
}
.machine:hover { border-color:var(--rule-strong) }
.cube {
  display:grid;
  place-items:center;
  width:42px;
  height:42px;
  border-radius:11px;
  color:#80c6ff;
  background:#1c3349;
  flex:none;
}
.cube[data-agent=claude] { color:#ffac84; background:#422b26 }
.cube[data-agent=codex] { color:#79e4c4; background:#163933 }
.cube[data-agent=gemini] { color:#bfa5ff; background:#30294a }
.identity { min-width:0; flex:1 }
.agent { text-transform:capitalize; font-size:13px }
.machine :deep(a) { text-decoration:none }
.machine h2 :deep(a:hover) { text-decoration:underline }
.resources { margin-top:22px; gap:14px; flex-wrap:wrap; color:var(--text-2); font-size:13px }
.resources span { gap:6px; white-space:nowrap }
.resources svg { color:var(--muted); flex:none }
.readout { min-height:48px; color:var(--muted); font-size:13px }
footer {
  border-top:1px solid var(--rule);
  margin-top:auto;
  padding:13px 0;
  color:var(--muted);
  font-size:12px;
  gap:6px;
  flex-wrap:wrap;
}
footer > :first-child:not(svg) { margin-right:auto }
footer :deep(.btn) { padding:0 9px; height:32px }
.err { overflow-wrap:anywhere; margin-top:8px }
@media(max-width:1040px) {
  .tools .filter { flex:1 0 100%; max-width:none }
  .tools { display:grid; grid-template-columns:1fr 1fr; gap:8px }
  .tools .filter { grid-column:1/-1 }
  .switch { width:fit-content }
  .tools select { width:100%; max-width:none; min-width:0; font-size:13px; padding:0 4px }
  .machine { padding:15px 14px 0 }
  .resources { gap:12px }
}
</style>
