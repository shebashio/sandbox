<script setup lang="ts">
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { num, unixSeconds } from '../api/proto'
import type { PublishedPort, Sandbox } from '../api/types'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import NewSandboxDialog from '../components/NewSandboxDialog.vue'
import PageHeader from '../components/PageHeader.vue'
import RelTime from '../components/RelTime.vue'
import Sparkline from '../components/Sparkline.vue'
import StateBadge from '../components/StateBadge.vue'
import type { Column } from '../components/types'
import { useSandboxActions } from '../composables/useSandboxActions'
import { useStats } from '../composables/useStats'
import { bytes, mib, percent } from '../lib/format'

const router = useRouter()
const { sandboxes, usage, history, loaded, lastError, status } = useStats()
const { busy, start, stop, remove } = useSandboxActions()
const filter = ref('')
const creating = ref(false)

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
  if (!q) return sandboxes.value
  return sandboxes.value.filter((s) =>
    [s.name, s.state?.replace('STATE_', ''), s.template, s.policy, s.workspace, s.id]
      .some((f) => (f ?? '').toLowerCase().includes(q)),
  )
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
  creating.value = false
  open(s)
}
</script>

<template>
  <section class="view" aria-labelledby="sandboxes-title">
    <PageHeader heading-id="sandboxes-title" title="Sandboxes" subtitle="Agents running in their own microVMs.">
      <FilterInput v-model="filter" placeholder="Filter sandboxes" label="Filter sandboxes" />
      <button type="button" class="btn btn-primary" @click="creating = true">
        <Icon name="plus" :size="15" /> New sandbox
      </button>
    </PageHeader>

    <p v-if="lastError && status !== 'open'" class="banner" role="alert">
      <Icon name="alert" :size="15" /> Live updates interrupted: {{ lastError }}. Reconnecting…
    </p>

    <EmptyState
      v-if="loaded && sandboxes.length === 0"
      brand
      title="No sandboxes yet"
      text="Create one to give an agent its own VM: a disk, a deny-by-default network and secrets it never sees."
    >
      <button type="button" class="btn btn-primary" @click="creating = true">
        <Icon name="plus" :size="15" /> New sandbox
      </button>
    </EmptyState>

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
      <template #empty>
        <EmptyState icon="search" title="No sandboxes match" :text="`Nothing matches “${filter}”.`">
          <button type="button" class="btn" @click="filter = ''">Clear filter</button>
        </EmptyState>
      </template>
    </DataTable>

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
.name {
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
</style>
