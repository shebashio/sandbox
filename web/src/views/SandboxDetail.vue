<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink } from 'vue-router'
import type { Sandbox } from '../api/types'
import type { ClusterDetail } from '../composables/useClusterDetail'
import { actions as labels } from '../composables/useClusterWorkspace'
import type { Lifecycle } from '../api/kubernetes'
import Icon from '../components/Icon.vue'
import StateBadge from '../components/StateBadge.vue'
import Tabs from '../components/Tabs.vue'
import type { TabDef } from '../components/types'
import NetworkView from './NetworkView.vue'
import ActivityTab from './sandbox/ActivityTab.vue'
import CheckpointsTab from './sandbox/CheckpointsTab.vue'
import LogsTab from './sandbox/LogsTab.vue'
import OverviewTab from './sandbox/OverviewTab.vue'
import PortsTab from './sandbox/PortsTab.vue'
import SettingsTab from './sandbox/SettingsTab.vue'
import TerminalTab from './sandbox/TerminalTab.vue'

const props = defineProps<{
  name: string
  sandbox: Sandbox | null
  tab?: string
  busy?: string
  cluster?: ClusterDetail
  actions: { id: Lifecycle; disabled: boolean }[]
}>()
const emit = defineEmits<{ select: [tab: string]; change: [action: Lifecycle] }>()
const terminal = ref<InstanceType<typeof TerminalTab>>()
defineExpose({ disconnect: () => terminal.value?.disconnect() })
const id = computed(() => props.sandbox?.id ?? '')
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

const tabs = computed(() => TABS.filter(t => {
  if (!props.cluster) return true
  if (t.id === 'terminal') return props.cluster.operator
  return ['overview', 'logs', 'activity', 'network'].includes(t.id)
}))
const current = computed(() => tabs.value.find(t => t.id === props.tab)?.id ?? 'overview')
const visitedTerminal = ref(current.value === 'terminal')
watch(current, t => {
  if (t === 'terminal') visitedTerminal.value = true
})
</script>

<template>
  <section class="detail" aria-labelledby="sb-title">
    <RouterLink to="/" class="back"><Icon name="back" :size="14" /> Sandboxes</RouterLink>
    <header class="head">
      <div class="title">
        <h1 id="sb-title"><span :id="cluster ? 'kube-selected' : undefined">{{ sandbox?.name || name }}</span></h1>
        <StateBadge v-if="sandbox" :state="sandbox.state" :cluster-state="cluster?.box.state" :busy="busy" />
        <span v-if="sandbox?.template" class="pill">{{ sandbox.template }}</span>
        <span v-if="cluster" class="muted">{{ cluster.name }}</span>
      </div>
      <div class="actions">
        <button v-for="action in actions" :key="action.id" type="button" class="btn"
          :class="{ 'btn-danger': action.id === 'remove' }" :disabled="action.disabled"
          :data-testid="cluster ? 'kube-' + action.id : undefined" @click="emit('change', action.id)">
          <Icon :name="labels[action.id].icon" :size="14" /> {{ labels[action.id].label }}
        </button>
      </div>
    </header>
    <slot />
    <p v-if="sandbox?.error" class="error-banner" role="alert"><Icon name="alert" :size="15" /> {{ sandbox.error }}</p>

    <Tabs :tabs="tabs" :model-value="current" label="Sandbox sections" @update:model-value="emit('select', $event)" />

    <div class="panel">
      <div v-if="!sandbox" class="loading" aria-busy="true">
        <span v-for="i in 5" :key="i" class="skeleton" :style="{ width: `${30 + i * 9}%` }" />
      </div>
      <template v-else>
        <div v-if="visitedTerminal" v-show="current === 'terminal'" id="panel-terminal" role="tabpanel" aria-labelledby="tab-terminal" class="fill">
          <TerminalTab ref="terminal" :cluster="cluster" :sandbox="sandbox" :active="current === 'terminal'" />
        </div>
        <div v-if="current !== 'terminal'" :id="`panel-${current}`" role="tabpanel" :aria-labelledby="`tab-${current}`" class="fill">
          <OverviewTab :cluster="cluster" v-if="current === 'overview'" :sandbox="sandbox" />
          <LogsTab :cluster="cluster" v-else-if="current === 'logs'" :sandbox="sandbox" />
          <ActivityTab :cluster="cluster" v-else-if="current === 'activity'" :sandbox="sandbox" />
          <template v-else-if="current === 'network'">
            <NetworkView v-if="id" :cluster="cluster" :key="id" :sandbox-id="id" />
            <p v-else class="danger-text" role="alert">Network history requires a sandbox ID.</p>
          </template>
          <PortsTab v-else-if="current === 'ports'" :sandbox="sandbox" />
          <CheckpointsTab v-else-if="current === 'checkpoints'" :sandbox="sandbox" />
          <SettingsTab v-else-if="current === 'settings'" :sandbox="sandbox" />
        </div>
      </template>
    </div>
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
  flex-wrap: wrap;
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
