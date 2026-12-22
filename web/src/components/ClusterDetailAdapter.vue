<script setup lang="ts">
import { computed, onScopeDispose, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import type { ClusterSandbox, Lifecycle } from '../api/kubernetes'
import { clusterSandbox, useClusterDetail } from '../composables/useClusterDetail'
import type { Workspace } from '../composables/useClusterTargets'
import { clusterSandboxLocation } from '../composables/useNavigation'
import { clusterStatus } from '../composables/useClusterWorkspace'
import SandboxDetail from '../views/SandboxDetail.vue'

const props = defineProps<{ workspace: Workspace; guest: ClusterSandbox; monitor: boolean }>()
const emit = defineEmits<{ reauthorize: []; attached: [value: boolean]; executing: [value: boolean] }>()
const route = useRoute()
const router = useRouter()
const { workspace } = props
const detail = ref<InstanceType<typeof SandboxDetail>>()
const sandbox = computed(() => clusterSandbox(props.guest, workspace.inventory!.template))
const latest = computed(() => workspace.operations.find(o => o.sandboxId === props.guest.id))
const tab = computed(() => {
  const value = route.name === 'sandbox' ? route.params.tab : props.monitor ? route.query.view : route.query.tab
  return typeof value === 'string' && value ? value : 'overview'
})
const cluster = useClusterDetail(workspace, () => props.guest, () => emit('reauthorize'),
  () => tab.value === 'logs' || tab.value === 'activity')
function select(tab: string) {
  void router.replace(clusterSandboxLocation(workspace.cluster.name, props.guest.id, tab))
}
watch(() => cluster.attached, value => emit('attached', value), { flush: 'sync' })
watch(() => cluster.executing, value => emit('executing', value), { flush: 'sync' })
let disposed = false
onScopeDispose(() => {
  disposed = true
  emit('attached', false)
  emit('executing', false)
})
const blocked = (id: Lifecycle) => disposed || cluster.executing || (cluster.attached &&
  (id === 'stop' || (id === 'save' && props.guest.saveMode !== 'disk')))
const actions = computed(() => cluster.operator && !props.monitor
  ? workspace.availableActions(props.guest).map(id => ({ id, disabled: cluster.disabled || blocked(id) }))
  : [])
function change(action: Lifecycle) {
  void workspace.change(action, props.guest.id, () => blocked(action), () => detail.value?.disconnect())
}
</script>

<template>
  <SandboxDetail ref="detail" :name="guest.name" :sandbox="sandbox" :tab="tab" :cluster="cluster"
    :actions="actions" @change="change" @select="select">
    <p v-if="!monitor && (tab === 'overview' || workspace.pending(guest.id) || latest?.state === 'failed')"
      class="progress muted" role="status" data-testid="kube-progress">{{ clusterStatus(guest, latest) }}</p>
  </SandboxDetail>
</template>

<style scoped>
.progress { margin-bottom:var(--sp-3); font-size:var(--fs-sm) }
</style>
