<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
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
import { useSandboxActions } from '../composables/useSandboxActions'
import { creation } from '../composables/useSandboxCreation'
import { useStats } from '../composables/useStats'
import { bytes, mib, percent } from '../lib/format'

const router = useRouter()
const { sandboxes, usage, history, loaded, lastError, status } = useStats()
const { busy, start, stop, remove } = useSandboxActions()
const filter = ref('')
const creating = ref(false)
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
const state = ref<State | ''>('')
const template = ref('')
const policy = ref('')
const sharing = ref(false)
const query = computed<ListRequest>(() => ({
  search: filter.value.trim() || undefined,
  state: state.value || undefined,
  template: template.value || undefined,
  policy: policy.value || undefined,
}))
const filtered = computed(() => Object.values(query.value).some(Boolean))
function choices(field: 'template' | 'policy', selected: string) {
  const values = sandboxes.value.map((s) => s[field] || '')
  return [...new Set([...values, selected].filter(Boolean))].sort()
}
const templates = computed(() => choices('template', template.value))
const policies = computed(() => choices('policy', policy.value))
const order = ref('name')
function clearFilters() {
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

const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const matches = sandboxes.value.filter((s) => {
    if (template.value && s.template !== template.value) return false
    if (policy.value && s.policy !== policy.value) return false
    if (state.value && s.state !== state.value) return false
    return !q || [s.name, s.state?.replace('STATE_', ''), s.template, s.policy, s.workspace, s.id, ...(s.ports ?? []).map(port)]
      .some((f) => f?.toLowerCase().includes(q))
  })
  if (order.value === 'new') matches.sort((a, b) => num(b.createdAtUnix) - num(a.createdAtUnix))
  if (order.value === 'running') matches.sort((a, b) => Number(isRunning(b)) - Number(isRunning(a)))
  return matches
})

const selected = ref<string[]>([])
const bulkPending = ref(false)
watch(rows, visible => {
  selected.value = selected.value.filter(id => visible.some(row => row.id === id))
})

const port = (p: PublishedPort) => `${p.boundPort || p.hostPort || '·'}→${p.sandboxPort ?? 0}`
const shortPath = (p: string | undefined) => {
  if (!p) return '—'
  const parts = p.split('/').filter(Boolean)
  return parts.length > 2 ? `…/${parts.slice(-2).join('/')}` : p
}
const isRunning = (s: Sandbox) => s.state === 'STATE_RUNNING'
const canStart = (s: Sandbox) => !busy.value[s.id ?? ''] && (s.state === 'STATE_STOPPED' || s.state === 'STATE_CREATED' || s.state === 'STATE_ERROR')
const canStop = (s: Sandbox) => !busy.value[s.id ?? ''] && (s.state === 'STATE_RUNNING' || s.state === 'STATE_STARTING')

function open(s: Sandbox) {
  void router.push({ name: 'sandbox', params: { name: s.name ?? s.id ?? '' } })
}
function onCreated(s: Sandbox) {
  clearFilters()
  creating.value = false
  open(s)
}
</script>

<template>
  <section class="view" aria-labelledby="sandboxes-title">
    <PageHeader heading-id="sandboxes-title" title="Sandboxes">
      <button class="btn" @click="sharing = true"><Icon name="terminal" /> CLI &amp; API</button>
      <button type="button" class="btn btn-primary" :disabled="!!creation" @click="creating = true">
        <Icon name="plus" :size="15" /> New sandbox
      </button>
    </PageHeader>

    <p v-if="lastError && status !== 'open'" class="banner" role="alert">
      <Icon name="alert" :size="15" /> Live updates interrupted: {{ lastError }}. Reconnecting…
    </p>

    <BulkActions v-model:selected="selected" v-model:pending="bulkPending" :rows="rows" />
    <FleetSummary v-if="loaded && sandboxes.length" />
    <EmptyState v-if="loaded && !sandboxes.length && creation" icon="sandboxes" title="Setting up your first sandbox"
      text="The sandbox will appear here after the host creates it." />
    <EmptyState v-else-if="loaded && !sandboxes.length" icon="sandboxes" title="Create your first sandbox"
      text="Choose an agent, a workspace and a network policy to launch an isolated microVM.">
      <button class="btn" @click="creating = true"><Icon name="plus" /> New sandbox</button>
    </EmptyState>
    <template v-else>
      <div class="tools">
        <FilterInput v-model="filter" placeholder="Search sandboxes…" label="Search sandboxes" />
        <select v-model="state" class="select" aria-label="Filter by state">
          <option value="">All states</option>
          <option v-for="label in ['Running','Stopped','Created','Starting','Stopping','Error']" :key="label"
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
        <article v-for="row in rows" :key="row.id" class="machine">
          <header>
            <input v-if="row.id" v-model="selected" type="checkbox" :value="row.id" :aria-label="'Select ' + (row.name || row.id)"
              :disabled="bulkPending || (selected.length >= 25 && !selected.includes(row.id))" @click.stop @keydown.stop />
            <span class="cube" :data-agent="row.template"><Icon name="sandboxes" :size="23" /></span>
            <div class="identity">
              <h2 class="ellipsis"><RouterLink :title="row.name" :to="{ name:'sandbox', params:{ name: row.name || row.id } }">{{ row.name || row.id }}</RouterLink></h2>
              <span class="muted agent">{{ row.template || '—' }}</span>
            </div>
            <StateBadge :state="row.state" :busy="busy[row.id ?? '']" />
          </header>
          <p v-if="row.error" class="err">{{ row.error }}</p>
          <div class="resources">
            <span><Icon name="system" /> {{ row.cpus || '—' }} vCPU</span>
            <span><Icon name="layers" /> {{ mib(num(row.memoryMib)) }}</span>
            <span class="ellipsis"><Icon name="policies" /> {{ row.policy || 'default' }}</span>
          </div>
          <div class="readout">
            <template v-if="isRunning(row)">
              CPU {{ percent(usage.get(row.id ?? '')?.cpuPct) }}
              <Sparkline :values="history.get(row.id ?? '') ?? []" />
              <span v-if="usage.has(row.id ?? '')">{{ bytes(usage.get(row.id ?? '')!.memUsed) }} used</span>
            </template>
            <span v-else class="ellipsis" :title="row.workspace">{{ shortPath(row.workspace) }}</span>
          </div>
          <footer>
            <RelTime :at="unixSeconds(row.createdAtUnix)" />
            <RouterLink v-if="isRunning(row)" class="btn" :to="{ name:'sandbox', params:{ name:row.name || row.id, tab:'terminal' } }">
              <Icon name="terminal" /> Terminal
            </RouterLink>
            <button v-if="canStop(row)" class="btn" :aria-label="'Stop ' + row.name" @click="stop(row)"><Icon name="stop" /> Stop</button>
            <button v-else class="btn" :disabled="!canStart(row)" :aria-label="'Start ' + row.name" @click="start(row)"><Icon name="play" /> Start</button>
            <button class="icon-btn" :aria-label="'Open ' + row.name" title="Details" @click="open(row)"><Icon name="chevron" /></button>
          </footer>
        </article>
      </div>
      <DataTable
        v-else
        :columns="COLUMNS"
        :rows="rows"
        :row-key="(s: Sandbox) => s.id ?? s.name ?? ''"
        :loading="!loaded"
        label="Sandboxes"
        clickable
        @row-click="open"
      >
        <template #cell-name="{ row }">
          <input v-if="row.id" v-model="selected" type="checkbox" :value="row.id" :aria-label="'Select ' + (row.name || row.id)"
            :disabled="bulkPending || (selected.length >= 25 && !selected.includes(row.id))" @click.stop @keydown.stop />
          <span class="name">{{ row.name }}</span>
          <span v-if="row.error" class="err ellipsis" :title="row.error">{{ row.error }}</span>
        </template>
        <template #cell-state="{ row }">
          <StateBadge :state="row.state" :busy="busy[row.id ?? '']" />
        </template>
        <template #cell-template="{ row }">{{ row.template || '—' }}</template>
        <template #cell-cpus="{ row }">{{ row.cpus || '—' }}</template>
        <template #cell-cpu="{ row }">
          <div v-if="isRunning(row)" class="cpu">
            <Sparkline :values="(history.get(row.id ?? '') ?? []).slice(-30)" :capacity="30" />
            <span class="num pct">{{ percent(usage.get(row.id ?? '')?.cpuPct) }}</span>
          </div>
          <span v-else class="muted">—</span>
        </template>
        <template #cell-memory="{ row }">
          <span v-if="usage.get(row.id ?? '')" class="num nowrap">
            {{ bytes(usage.get(row.id ?? '')?.memUsed ?? 0) }}
            <span class="muted">/ {{ bytes(usage.get(row.id ?? '')?.memTotal ?? 0) }}</span>
          </span>
          <span v-else class="muted num">{{ mib(num(row.memoryMib)) }}</span>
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
            <RouterLink v-if="isRunning(row)" class="icon-btn" :aria-label="'Terminal for ' + row.name"
              :to="{ name: 'sandbox', params: { name: row.name || row.id, tab: 'terminal' } }">
              <Icon name="terminal" />
            </RouterLink>
            <button
              v-if="!canStop(row)"
              type="button"
              class="icon-btn"
              :disabled="!canStart(row)"
              :aria-label="`Start ${row.name}`"
              title="Start"
              @click="start(row)"
            >
              <Icon name="play" :size="15" />
            </button>
            <button
              v-else
              type="button"
              class="icon-btn"
              :aria-label="`Stop ${row.name}`"
              title="Stop"
              @click="stop(row)"
            >
              <Icon name="stop" :size="15" />
            </button>
            <button
              type="button"
              class="icon-btn"
              :disabled="!!busy[row.id ?? '']"
              :aria-label="`Remove ${row.name}`"
              title="Remove"
              @click="remove(row)"
            >
              <Icon name="trash" :size="15" />
            </button>
            <button type="button" class="icon-btn" :aria-label="`Open ${row.name}`" title="Details" @click="open(row)">
              <Icon name="chevron" :size="15" />
            </button>
          </div>
        </template>
      </DataTable>
    </template>

    <FleetQuery :open="sharing" :query="query" @close="sharing = false" />
    <NewSandboxDialog :open="creating" @close="creating = false" @created="onCreated" />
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
  justify-content: flex-end;
  gap: 2px;
}
.banner {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: var(--sp-4);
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
.machine a { text-decoration:none }
.machine h2 a:hover { text-decoration:underline }
.resources { margin-top:22px; gap:18px; color:var(--text-2); font-size:13px }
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
footer .btn { padding:0 9px; height:32px }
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
