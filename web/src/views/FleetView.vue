<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { RouterLink } from 'vue-router'
import { errorMessage, request } from '../api/client'
import { num, unixSeconds } from '../api/proto'
import { fleetBase, invalidTarget, remote } from '../api/target'
import { ALL_STATES, type Sandbox } from '../api/types'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import RelTime from '../components/RelTime.vue'
import StateBadge from '../components/StateBadge.vue'
import type { Column } from '../components/types'
import { useMe } from '../composables/useMe'
import { mib } from '../lib/format'
import NotFoundView from './NotFoundView.vue'

type Machine = Required<Pick<Sandbox, 'id' | 'name' | 'template' | 'policy' | 'cpus' | 'memoryMib' | 'createdAtUnix' | 'state'>>
interface Host {
  name: string
  generation: string | null
  error: string | null
  sandboxes: Machine[]
}

const columns: Column[] = [
  { key: 'name', label: 'Sandbox' },
  { key: 'host', label: 'Host' },
  { key: 'state', label: 'State' },
  { key: 'template', label: 'Template', wide: true },
  { key: 'policy', label: 'Policy', wide: true },
  { key: 'resources', label: 'Configured', wide: true, align: 'right' },
  { key: 'age', label: 'Age', wide: true, align: 'right' },
]

function validMachine(s: Machine) {
  return typeof s?.id === 'string' && /^[a-f0-9]{12}$/.test(s.id)
    && [s.name, s.template, s.policy, s.memoryMib, s.createdAtUnix].every(v => typeof v === 'string')
    && Number.isInteger(s.cpus) && s.cpus >= 0 && ALL_STATES.includes(s.state)
    && /^\d+$/.test(s.memoryMib) && /^-?\d+$/.test(s.createdAtUnix)
    && Number.isFinite(new Date(Number(s.createdAtUnix) * 1000).getTime())
}

function parseHosts(data: { hosts: Host[] }) {
  if (!Array.isArray(data?.hosts) || !data.hosts.length) throw new Error('Invalid fleet response.')
  const seen = new Set<string>()
  return data.hosts.map((host, index) => {
    const { name, generation, error, sandboxes } = host
    // Only the explicit local entry may generate controller links. fleetBase
    // validates both the remote alias and its generation before building URLs.
    const local = name === 'local'
    if (local !== (index === 0) || local !== (generation === null)
      || seen.has(name) || (error !== null && (typeof error !== 'string' || !error.trim()))) {
      throw new Error('Invalid fleet registration.')
    }
    seen.add(name)
    const base = generation === null ? '/' : fleetBase({ name, generation })
    if (!Array.isArray(sandboxes) || !sandboxes.every(validMachine)) {
      return { name, base, error: 'Invalid sandbox list.', sandboxes: [] }
    }
    return { name, base, error, sandboxes: error ? [] : sandboxes }
  })
}

const { me, ready } = useMe()
const controller = computed(() => !remote && !invalidTarget && me.value?.mode === 'local')
const hosts = shallowRef<ReturnType<typeof parseHosts>>([])
const updated = ref<Date | null>(null)
const busy = ref(false)
const failure = ref('')
const search = ref('')
const selected = ref('')
const current = computed(() => hosts.value.find(host => host.base === selected.value))
const failed = computed(() => hosts.value.filter(host => host.error))
const machines = computed(() => hosts.value.flatMap(host => host.sandboxes.map(s => ({
  ...s, host: host.name, base: host.base, href: host.base + 'sandboxes/' + s.id,
}))))
const running = computed(() => machines.value.filter(s => s.state === 'STATE_RUNNING').length)
const filtered = computed(() => !!(selected.value || search.value.trim()))
const rows = computed(() => {
  const q = search.value.trim().toLowerCase()
  return machines.value.filter(s => (!selected.value || selected.value === s.base)
    && (!q || [s.name, s.id, s.host, s.template, s.policy, s.state.slice(6)].some(v => v.toLowerCase().includes(q))))
})
function clearFilters() {
  selected.value = ''
  search.value = ''
}

let active: AbortController | undefined
async function refresh() {
  if (!controller.value || active) return
  const abort = new AbortController()
  active = abort
  busy.value = true
  try {
    const data = await request<{ hosts: Host[] }>('GET', '/api/v1/fleet/sandboxes', undefined, { signal: abort.signal })
    if (abort.signal.aborted) return
    hosts.value = parseHosts(data)
    updated.value = new Date()
    failure.value = ''
  } catch (e) {
    if (!abort.signal.aborted) failure.value = errorMessage(e)
  } finally {
    if (active === abort) {
      active = undefined
      busy.value = false
    }
  }
}

watch(controller, (enabled, _, cleanup) => {
  if (!enabled) return
  void refresh()
  const refreshVisible = () => { if (!document.hidden) void refresh() }
  const timer = window.setInterval(refreshVisible, 30_000)
  document.addEventListener('visibilitychange', refreshVisible)
  cleanup(() => {
    window.clearInterval(timer)
    document.removeEventListener('visibilitychange', refreshVisible)
    active?.abort()
    active = undefined
    busy.value = false
    hosts.value = []
    updated.value = null
  })
}, { immediate: true })
</script>

<template>
  <p v-if="!ready" class="muted" role="status">Checking controller…</p>
  <NotFoundView v-else-if="!controller" />
  <section v-else class="fleet" aria-labelledby="fleet-title">
    <PageHeader heading-id="fleet-title" title="Fleet" subtitle="Local and registered hosts · Refreshes every 30 seconds">
      <RouterLink class="btn" to="/hosts"><Icon name="tenants" /> Manage hosts</RouterLink>
      <button class="btn" :disabled="busy" @click="refresh">
        <Icon name="refresh" /> {{ busy ? 'Refreshing…' : 'Refresh' }}
      </button>
    </PageHeader>

    <p v-if="failure" role="alert" class="notice">
      Could not refresh the fleet. {{ failure }} <strong v-if="updated">Showing the last successful inventory.</strong>
    </p>
    <div v-if="updated" class="summary num">
      <span><strong>{{ hosts.length - failed.length }} / {{ hosts.length }}</strong> {{ hosts.length === 1 ? 'host' : 'hosts' }} reporting</span>
      <span><strong>{{ machines.length }}</strong> {{ machines.length === 1 ? 'sandbox' : 'sandboxes' }}</span>
      <span class="running"><strong>{{ running }}</strong> running</span>
      <span class="updated">Updated <RelTime :at="updated" /></span>
    </div>
    <div v-if="failed.length" class="notice" role="status">
      <strong><Icon name="alert" :size="15" /> {{ failed.length }} {{ failed.length === 1 ? 'host' : 'hosts' }} unavailable</strong>
      <ul>
        <li v-for="host in failed" :key="host.base"><b class="mono">{{ host.name }}</b> {{ host.error }}</li>
      </ul>
    </div>

    <template v-if="updated || !failure">
      <div class="tools">
        <FilterInput v-model="search" label="Search sandboxes" placeholder="Search name, ID, host, state, template or policy" />
        <select v-model="selected" class="select" aria-label="Filter by host">
          <option value="">All hosts</option>
          <option v-if="selected && !current" :value="selected" disabled>Registration changed</option>
          <option v-for="host in hosts" :key="host.base" :value="host.base">
            {{ host.name }} · {{ host.error ? 'unavailable' : host.sandboxes.length }}
          </option>
        </select>
        <template v-if="filtered">
          <span class="muted num" role="status">{{ rows.length }} of {{ machines.length }} sandboxes</span>
          <button class="btn btn-sm" @click="clearFilters">Clear filters</button>
        </template>
      </div>
      <DataTable label="Fleet sandboxes" :columns="columns" :rows="rows" :row-key="row => row.href" :loading="!updated">
        <template #cell-name="{ row }">
          <!-- Remote navigation must load a new document so every transport switches host. -->
          <a v-if="row.base !== '/'" :href="row.href" :aria-label="row.name + ' on ' + row.host">{{ row.name }}</a>
          <RouterLink v-else :to="row.href" :aria-label="row.name + ' on local'">{{ row.name }}</RouterLink>
          <code class="muted">{{ row.id }}</code>
        </template>
        <template #cell-host="{ row }"><span class="mono host">{{ row.host }}</span></template>
        <template #cell-state="{ row }"><StateBadge :state="row.state" /></template>
        <template #cell-template="{ row }"><span class="template">{{ row.template || '—' }}</span></template>
        <template #cell-policy="{ row }">{{ row.policy || 'default' }}</template>
        <template #cell-resources="{ row }"><span class="nowrap">{{ row.cpus }} vCPU · {{ mib(num(row.memoryMib)) }}</span></template>
        <template #cell-age="{ row }"><RelTime :at="unixSeconds(row.createdAtUnix)" short /></template>
        <template #empty>
          <EmptyState v-if="selected && !current" title="This host registration changed" text="Select a current host or clear the filters." />
          <EmptyState v-else-if="current?.error || failed.length === hosts.length" icon="alert" title="Inventory unavailable" text="Check the host errors above and refresh." />
          <EmptyState v-else-if="filtered" icon="search" title="No matching sandboxes" text="Try another host or clear the filters." />
          <EmptyState v-else icon="sandboxes" title="No sandboxes on reporting hosts">
            <RouterLink class="btn" to="/">Open local sandboxes</RouterLink>
          </EmptyState>
        </template>
      </DataTable>
    </template>
  </section>
</template>

<style scoped>
.fleet { min-width: 0; font-size: var(--fs-sm) }
.summary, .tools { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: var(--sp-4) }
.summary { padding: 14px 0; border-block: 1px solid var(--rule); color: var(--muted); column-gap: var(--sp-5) }
.summary strong { color: var(--text); font-size: var(--fs-lg); margin-right: 3px }
.running strong { color: var(--green) }
.updated { margin-left: auto }
.notice { padding: 12px 16px; margin-bottom: var(--sp-4); background: var(--panel); border-left: 3px solid var(--amber); overflow-wrap: anywhere }
.notice strong { color: var(--amber) }
.notice svg { vertical-align: text-bottom }
ul { list-style: none; margin: 6px 0 0; padding: 0; max-height: 9em; overflow: auto; color: var(--text-2) }
li + li { margin-top: 4px }
li b { margin-right: 6px; color: var(--text) }
.tools .filter { width: 365px }
.select { width: auto; max-width: 100%; min-width: 155px; height: 32px; font-size: var(--fs-sm) }
a.btn { text-decoration: none }
a:not(.btn), .host, .template { overflow-wrap: anywhere }
a:not(.btn) { font-weight: 600 }
code { display: block; margin-top: 2px }
@media (max-width: 640px) {
  .updated { margin-left: 0 }
  .tools .filter, .select { width: 100% }
  .fleet :deep(th), .fleet :deep(td) { padding-inline: 7px }
}
</style>
