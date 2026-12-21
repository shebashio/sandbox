<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ApiError, rpc } from '../api/client'
import type { Sandbox } from '../api/types'
import EmptyState from '../components/EmptyState.vue'
import Icon from '../components/Icon.vue'
import StateBadge from '../components/StateBadge.vue'
import Tabs from '../components/Tabs.vue'
import type { TabDef } from '../components/types'
import { useSandboxActions } from '../composables/useSandboxActions'
import { useStats } from '../composables/useStats'
import NetworkView from './NetworkView.vue'
import ActivityTab from './sandbox/ActivityTab.vue'
import CheckpointsTab from './sandbox/CheckpointsTab.vue'
import LogsTab from './sandbox/LogsTab.vue'
import OverviewTab from './sandbox/OverviewTab.vue'
import PortsTab from './sandbox/PortsTab.vue'
import SettingsTab from './sandbox/SettingsTab.vue'
import TerminalTab from './sandbox/TerminalTab.vue'

const props = defineProps<{ name: string; tab?: string }>()
const router = useRouter()
const { byName, loaded } = useStats()
const { busy, start, stop, remove } = useSandboxActions()

const TABS: TabDef[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'terminal', label: 'Terminal' },
  { id: 'logs', label: 'Logs' },
  { id: 'activity', label: 'Activity' },
  { id: 'network', label: 'Network' },
  { id: 'ports', label: 'Ports' },
  { id: 'checkpoints', label: 'Checkpoints' },
  { id: 'settings', label: 'Settings' },
]

const current = computed(() => (TABS.some((t) => t.id === props.tab) ? (props.tab as string) : 'overview'))
const visitedTerminal = ref(current.value === 'terminal')
watch(current, (t) => {
  if (t === 'terminal') visitedTerminal.value = true
})
function selectTab(id: string) {
  void router.replace({ name: 'sandbox', params: { name: props.name, tab: id === 'overview' ? '' : id } })
}

// The live list is the source; Get fills in before it arrives and tells a
// missing sandbox from a slow stream.
const fetched = ref<Sandbox | null>(null)
const missing = ref(false)
const fetchError = ref<string | null>(null)
async function fetchOne() {
  const name = props.name
  try {
    const result = await rpc<Sandbox>('Sandboxes', 'Get', { sandbox: name })
    if (name !== props.name) return
    fetched.value = result
    missing.value = false
    fetchError.value = null
  } catch (e) {
    if (name !== props.name) return
    if (e instanceof ApiError && e.status === 404) missing.value = true
    else fetchError.value = e instanceof Error ? e.message : String(e)
  }
}
watch(() => props.name, () => {
  fetched.value = null
  missing.value = false
  fetchError.value = null
  void fetchOne()
}, { immediate: true })

const live = computed(() => byName(props.name))
const sandbox = computed<Sandbox | null>(() => live.value ?? (loaded.value && !live.value && missing.value ? null : fetched.value))
watch(
  () => [loaded.value, !!live.value] as const,
  ([isLoaded, present], before) => {
    // It vanished from the live list: removed elsewhere.
    if (isLoaded && !present && before?.[1]) void fetchOne()
  },
)

const id = computed(() => sandbox.value?.id ?? '')
const state = computed(() => sandbox.value?.state)
const isBusy = computed(() => !!busy.value[id.value])
const canStart = computed(
  () => !isBusy.value && (state.value === 'STATE_STOPPED' || state.value === 'STATE_CREATED' || state.value === 'STATE_ERROR'),
)
const canStop = computed(() => !isBusy.value && (state.value === 'STATE_RUNNING' || state.value === 'STATE_STARTING'))

async function onRemove() {
  if (sandbox.value && (await remove(sandbox.value))) void router.push({ name: 'sandboxes' })
}
</script>

<template>
  <section class="detail" aria-labelledby="sb-title">
    <RouterLink to="/" class="back"><Icon name="back" :size="14" /> Sandboxes</RouterLink>

    <EmptyState
      v-if="missing && !live"
      icon="sandboxes"
      title="No such sandbox"
      :text="`There is no sandbox named “${name}”. It may have been removed.`"
    >
      <RouterLink to="/" class="btn">Back to sandboxes</RouterLink>
    </EmptyState>

    <template v-else>
      <header class="head">
        <div class="title">
          <h1 id="sb-title">{{ sandbox?.name || name }}</h1>
          <StateBadge v-if="sandbox" :state="sandbox.state" :busy="busy[id]" />
          <span v-if="sandbox?.template" class="pill">{{ sandbox.template }}</span>
        </div>
        <div class="actions">
          <button v-if="canStop" type="button" class="btn" @click="sandbox && stop(sandbox)">
            <Icon name="stop" :size="14" /> Stop
          </button>
          <button v-else type="button" class="btn" :disabled="!canStart" @click="sandbox && start(sandbox)">
            <Icon name="play" :size="14" /> Start
          </button>
          <button type="button" class="btn btn-danger" :disabled="!sandbox || isBusy" @click="onRemove">
            <Icon name="trash" :size="14" /> Remove
          </button>
        </div>
      </header>
      <p v-if="fetchError && !sandbox" class="danger-text" role="alert">{{ fetchError }}</p>
      <p v-if="sandbox?.error" class="error-banner" role="alert"><Icon name="alert" :size="15" /> {{ sandbox.error }}</p>

      <Tabs :tabs="TABS" :model-value="current" label="Sandbox sections" @update:model-value="selectTab" />

      <div class="panel">
        <div v-if="!sandbox" class="loading" aria-busy="true">
          <span v-for="i in 5" :key="i" class="skeleton" :style="{ width: `${30 + i * 9}%` }" />
        </div>
        <template v-else>
          <div v-if="visitedTerminal" v-show="current === 'terminal'" id="panel-terminal" role="tabpanel" aria-labelledby="tab-terminal" class="fill">
            <TerminalTab :sandbox="sandbox" :active="current === 'terminal'" />
          </div>
          <div v-if="current !== 'terminal'" :id="`panel-${current}`" role="tabpanel" :aria-labelledby="`tab-${current}`" class="fill">
            <OverviewTab v-if="current === 'overview'" :sandbox="sandbox" />
            <LogsTab v-else-if="current === 'logs'" :sandbox="sandbox" />
            <ActivityTab v-else-if="current === 'activity'" :sandbox="sandbox" />
            <template v-else-if="current === 'network'">
              <NetworkView v-if="id" :key="id" :sandbox-id="id" />
              <p v-else class="danger-text" role="alert">Network history requires a sandbox ID.</p>
            </template>
            <PortsTab v-else-if="current === 'ports'" :sandbox="sandbox" />
            <CheckpointsTab v-else-if="current === 'checkpoints'" :sandbox="sandbox" />
            <SettingsTab v-else-if="current === 'settings'" :sandbox="sandbox" />
          </div>
        </template>
      </div>
    </template>
  </section>
</template>

<style scoped>
.detail {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
.back {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  align-self: flex-start;
  margin-bottom: var(--sp-3);
  color: var(--muted);
  font-size: var(--fs-sm);
  text-decoration: none;
}
.back:hover {
  color: var(--text);
}
.head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  flex-wrap: wrap;
  margin-bottom: var(--sp-4);
}
.title {
  display: flex;
  align-items: center;
  gap: var(--sp-4);
  flex-wrap: wrap;
  min-width: 0;
}
h1 {
  word-break: break-all;
}
.actions {
  display: flex;
  gap: var(--sp-2);
}
.error-banner {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-bottom: var(--sp-4);
  padding: 10px 12px;
  border: 1px solid rgba(255, 95, 86, 0.45);
  border-radius: var(--radius);
  color: var(--red);
  font-size: var(--fs-sm);
}
.panel {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
  padding-top: var(--sp-5);
}
.fill {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
.loading {
  display: flex;
  flex-direction: column;
  gap: 14px;
  padding: var(--sp-4) 0;
}
</style>
