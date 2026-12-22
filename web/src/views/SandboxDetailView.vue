<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ApiError, rpc } from '../api/client'
import type { Sandbox } from '../api/types'
import EmptyState from '../components/EmptyState.vue'
import SandboxDetail from './SandboxDetail.vue'
import type { Lifecycle } from '../api/kubernetes'
import { useSandboxActions } from '../composables/useSandboxActions'
import { useStats } from '../composables/useStats'

const props = defineProps<{ name: string; tab?: string }>()
const router = useRouter()
const { byName, loaded } = useStats()
const { busy, start, stop, remove } = useSandboxActions()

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

const actions = computed(() => [
  { id: canStop.value ? 'stop' as const : 'start' as const, disabled: !canStop.value && !canStart.value },
  { id: 'remove' as const, disabled: !sandbox.value || isBusy.value },
])
async function change(action: Lifecycle) {
  const box = sandbox.value
  if (!box) return
  if (action === 'stop') await stop(box)
  if (action === 'start') await start(box)
  if (action === 'remove' && await remove(box)) void router.push({ name: 'sandboxes' })
}
</script>

<template>
  <EmptyState v-if="missing && !live" icon="sandboxes" title="No such sandbox"
    :text="`There is no sandbox named “${name}”. It may have been removed.`">
    <RouterLink to="/" class="btn">Back to sandboxes</RouterLink>
  </EmptyState>
  <SandboxDetail v-else :key="name" :name="name" :tab="tab" :sandbox="sandbox" :actions="actions"
    :busy="busy[id]" @change="change" @select="selectTab">
    <p v-if="fetchError && !sandbox" class="danger-text" role="alert">{{ fetchError }}</p>
  </SandboxDetail>
</template>
