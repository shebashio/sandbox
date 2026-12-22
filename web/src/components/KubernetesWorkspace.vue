<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { onBeforeRouteLeave, onBeforeRouteUpdate, useRoute, useRouter } from 'vue-router'
import { confirm } from '../composables/useConfirm'
import { clusterSandboxLocation, type ClusterView } from '../composables/useNavigation'
import type { Cluster } from '../api/kubernetes'
import { saveLabel, useClusterWorkspace } from '../composables/useClusterWorkspace'
import KubernetesCreateDialog from './KubernetesCreateDialog.vue'
import EmptyState from './EmptyState.vue'
import Icon from './Icon.vue'
import ClusterDetailAdapter from './ClusterDetailAdapter.vue'
import RelTime from './RelTime.vue'

const props = defineProps<{ cluster: Cluster; unverified: boolean; view?: ClusterView; guestId?: string }>()
const monitor = computed(() => props.view === 'activity')
const manage = computed(() => !monitor.value && props.view !== 'operations')
const emit = defineEmits<{ reauthorize: [] }>()
const router = useRouter()
const route = useRoute()
const source = useClusterWorkspace(props.cluster, () => emit('reauthorize'), () => props.unverified)
const workspace = reactive(source)
const {
  inventory, selected, selectedId, sandboxes, operations, failure, refreshing,
  refresh, submitting, submitError, uncertain, operator, locked, full, capacityLabel, unavailable, retry,
} = source
// A pinned detail link must never fall back to the first guest.
const pinned = props.guestId !== undefined
if (props.guestId !== undefined) selectedId.value = props.guestId
function select(id: string) {
  if (route.name === 'kubernetes') {
    void router.push(clusterSandboxLocation(props.cluster.name, id, monitor.value ? 'activity' : undefined))
  } else {
    selectedId.value = id
  }
}
const opening = ref(false)
const executing = ref(false)
const attached = ref(false)
if (route.name === 'kubernetes' || pinned) {
  const mayLeave = () => !attached.value || confirm({
    title: 'Disconnect terminal?',
    message: 'Leaving this view closes the active terminal session. The sandbox keeps running.',
    confirmLabel: 'Disconnect',
  })
  onBeforeRouteLeave(mayLeave)
  onBeforeRouteUpdate((to, from) =>
    to.query.cluster === from.query.cluster && to.params.name === from.params.name &&
    to.query.view !== 'operations' ? true : mayLeave())
}
function guestName(id: string) {
  return sandboxes.value.find(s => s.id === id)?.name ?? id
}
</script>

<template>
  <div v-if="!pinned" class="toolbar">
    <div v-if="inventory && manage" class="facts">
      <span><Icon name="layers" /> {{ inventory.templates?.join(' · ') ?? inventory.template }}</span>
      <span><Icon name="policies" /> {{ inventory.policy === 'agent-https' ? 'agent-https · agent templates only' : inventory.policy }}</span>
      <span><Icon name="lock" /> Encrypted /workspace</span>
      <span v-if="inventory.available !== undefined">{{ capacityLabel }}</span>
      <span v-else>Capacity <strong>{{ inventory.capacity }}</strong> · {{ full ? 'Full' : sandboxes.length + ' allocated here' }}</span>
    </div>
    <div class="controls">
      <button type="button" class="btn" data-testid="kube-refresh" :disabled="refreshing || submitting" @click="refresh">
        <Icon name="refresh" /> Refresh
      </button>
      <button v-if="operator && manage" type="button" data-testid="kube-new" class="btn btn-primary"
        :disabled="!inventory || locked || executing || attached || full" @click="submitError = ''; opening = true"><Icon name="plus" /> New sandbox</button>
    </div>
  </div>
  <p v-if="failure" class="warning" role="alert">
    {{ failure }} Reconnecting… <span v-if="inventory">Showing the last known state.</span>
  </p>
  <div v-if="submitError && !opening" class="warning" role="alert">
    {{ submitError }}
    <template v-if="uncertain">
      The {{ uncertain.change.action }} request may have been accepted. Check operations or retry with the same request ID.
      <button class="btn btn-sm" data-testid="kube-retry" :disabled="unavailable" @click="retry">Retry request</button>
    </template>
    <button class="btn btn-sm" @click="uncertain = undefined; submitError = ''">Dismiss</button>
  </div>
  <p v-if="!inventory && !failure" class="muted" role="status">Loading sandboxes…</p>
  <template v-if="inventory">
    <div v-if="view !== 'operations'" class="content">
      <div v-if="sandboxes.length" :class="pinned ? 'content' : 'workspace card'">
        <section v-if="!pinned" class="roster" aria-label="Cluster sandboxes">
          <h2>Sandboxes <span class="muted num">{{ sandboxes.length }}</span></h2>
          <button v-for="s in sandboxes" :key="s.id" class="choice" :aria-pressed="s.id === selectedId"
            data-testid="kube-sandbox" :data-cluster="cluster.name" :data-sandbox-id="s.id" :data-state="s.state" @click="select(s.id)">
            <span><Icon name="sandboxes" /> {{ s.name }}</span>
            <span class="status" :data-state="s.state">{{ s.state }} · {{ s.template ?? inventory.template }}</span>
            <span v-if="s.saveMode" class="mode muted">{{ saveLabel(s) }} · {{ s.policy }}</span>
          </button>
        </section>
        <ClusterDetailAdapter v-if="selected" :key="selected.id" :class="{ inset: !pinned }"
          :workspace="workspace" :guest="selected" :monitor="monitor"
          @executing="executing = $event" @attached="attached = $event" @reauthorize="emit('reauthorize')" />
        <EmptyState v-else icon="sandboxes" title="Sandbox unavailable" text="Check the selected cluster and sandbox."><RouterLink to="/" class="btn">Back to sandboxes</RouterLink></EmptyState>
      </div>
      <EmptyState v-else class="card" icon="sandboxes" title="No sandboxes on this cluster"
        :text="!operator ? 'An operator can create a sandbox here.' : inventory.saveMode === 'disk'
          ? 'New sandboxes boot automatically. Save to disk to release compute.' : 'New sandboxes boot automatically. Save files in /workspace to keep them across stops.'" />

    </div>
    <section v-if="!monitor && !pinned" class="history" aria-labelledby="kube-operations">
      <h2 id="kube-operations">Operations</h2>
      <p v-if="!operations.length" class="muted">No operations yet.</p>
      <ol v-else aria-live="polite" aria-relevant="additions text" data-testid="kube-operations">
        <li v-for="op in operations" :key="op.id" :data-operation-id="op.id" :data-state="op.state">
          <span class="status" :data-state="op.state">{{ op.state }}</span>
          <span><strong>{{ op.action }}</strong> ·
            <RouterLink v-if="view === 'operations'" :to="clusterSandboxLocation(cluster.name, op.sandboxId)">{{ guestName(op.sandboxId) }}</RouterLink>
            <template v-else>{{ guestName(op.sandboxId) }}</template>
          </span>
          <span class="text-2">{{ op.message }}</span>
          <code class="muted" :title="op.id">{{ op.id.slice(0, 8) }}</code>
          <RelTime class="muted" :at="new Date(op.createdAt * 1000)" />
        </li>
      </ol>
    </section>
  </template>
  <KubernetesCreateDialog v-if="opening" :workspace="workspace" @close="opening = false" @created="select" />
</template>

<style scoped>
.toolbar, .controls, .facts, .facts span, .choice span { display:flex; align-items:center; flex-wrap:wrap; gap:8px }
.toolbar { justify-content:space-between; gap:12px }
.toolbar { border-block:1px solid var(--rule); padding:12px 0; margin-bottom:20px }
.facts { gap:8px 20px; color:var(--text-2) }
.facts svg { color:var(--muted) }
.workspace { display:grid; grid-template-columns:minmax(205px, 27%) minmax(0,1fr); overflow-wrap:anywhere }
.roster { border-right:1px solid var(--rule); padding:16px 10px; min-width:0 }
.roster h2 { padding:4px 10px 12px }
.roster h2 span { margin-left:6px; font-size:var(--fs-sm) }
.choice { display:flex; flex-direction:column; align-items:flex-start; gap:4px; width:100%; padding:12px;
  background:transparent; color:var(--text); font:inherit; font-size:var(--fs-md); font-weight:600; text-align:left;
  cursor:pointer; border:0; border-radius:var(--radius) }
.choice:hover { background:var(--hover) }
.choice[aria-pressed=true] { background:var(--selected) }
.choice[aria-pressed=true] svg { color:var(--green) }
.choice .status, .choice .mode { margin-left:24px }
.choice .mode { font-size:var(--fs-xs); font-weight:400 }
.status { display:inline-flex; gap:7px; align-items:center; font-weight:600; font-size:var(--fs-sm); text-transform:capitalize; color:var(--amber) }
.status::before { content:''; width:7px; height:7px; border-radius:50%; background:currentColor }
.status[data-state=succeeded], .choice .status[data-state=running] { color:var(--green) }
.status:is([data-state=stopped],[data-state=retained]) { color:var(--muted) }
.status[data-state=failed] { color:var(--red) }
.content { display:flex; flex:1; flex-direction:column; min-width:0; min-height:0 }
.inset { min-width:0; padding:var(--sp-5) }
.warning { background:var(--panel-raised); border-left:3px solid var(--amber); margin:12px 0; padding:12px; overflow-wrap:anywhere }
.warning button { margin:4px }
.history { margin-top:24px }
.history h2 { margin-bottom:12px }
ol { list-style:none; padding:0; margin:0; max-height:24rem; overflow:auto }
li { display:grid; grid-template-columns:95px minmax(120px, 1fr) 2fr auto auto; align-items:baseline; gap:12px;
  padding:12px 0; border-top:1px solid var(--rule); overflow-wrap:anywhere }
li strong { text-transform:capitalize }
@media (max-width: 1100px) {
  li { grid-template-columns:95px minmax(0,1fr) auto }
  li .text-2 { grid-column:2/-1 }
  li code { display:none }
  li time { grid-area:1/3 }
}
@media (max-width: 720px) {
  .workspace { grid-template-columns:minmax(0,1fr) }
  .roster { border-right:0; border-bottom:1px solid var(--rule); padding:10px }
  .choice { flex-direction:row; justify-content:space-between; flex-wrap:wrap; padding:9px }
  .choice .status, .choice .mode { margin-left:0 }
  .inset { padding:16px }
  .facts { gap:8px 14px }
  li { gap:6px }
  li .text-2 { grid-column:1/-1 }
}
</style>
