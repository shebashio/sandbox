<script setup lang="ts">
import { computed } from 'vue'
import { clusterSandboxLocation } from '../composables/useNavigation'
import type { InventoryRow } from '../composables/useSandboxInventory'

const props = defineProps<{ row: InventoryRow; terminal?: boolean }>()
const location = computed(() => {
  const { row } = props
  if (row.kind === 'cluster') {
    return clusterSandboxLocation(row.workspaceApi.cluster.name, row.id, props.terminal ? 'terminal' : '')
  }
  return { name: 'sandbox', params: { name: row.name || row.id, tab: props.terminal ? 'terminal' : '' } }
})
</script>

<template>
  <!-- SSH switches documents. The registered generation forms part of the router base. -->
  <a v-if="row.kind === 'ssh'" :href="row.href + (terminal ? '/terminal' : '')"><slot /></a>
  <RouterLink v-else :to="location"><slot /></RouterLink>
</template>
