<script setup lang="ts">
import type { Lifecycle } from '../api/kubernetes'
import { actions } from '../composables/useClusterWorkspace'
import type { InventoryRow } from '../composables/useSandboxInventory'
import Icon from './Icon.vue'
import InventoryLink from './InventoryLink.vue'

defineProps<{ row: InventoryRow; available: Lifecycle[]; disabled: boolean; compact?: boolean }>()
defineEmits<{ change: [action: Lifecycle]; remove: [] }>()
</script>

<template>
  <InventoryLink v-if="row.kind !== 'cluster' && row.state === 'STATE_RUNNING'" :row="row" terminal
    :class="compact ? 'icon-btn' : 'btn'" :aria-label="'Terminal for ' + row.name">
    <Icon name="terminal" /><template v-if="!compact"> Terminal</template>
  </InventoryLink>
  <InventoryLink v-if="row.kind === 'cluster'" :row="row" :terminal="row.workspaceApi.operator && row.guest.state === 'running' && !disabled" :class="compact ? 'icon-btn' : 'btn'"
    :aria-label="'Open ' + row.name + ' on ' + row.label" data-testid="kube-open">
    <template v-if="row.workspaceApi.operator && row.guest.state === 'running' && !disabled">
      <Icon name="terminal" /><template v-if="!compact"> {{ row.workspaceApi.supportsLive(row.guest) ? 'Terminal' : 'Command' }}</template>
    </template>
    <template v-else><Icon name="chevron" /><template v-if="!compact"> Details</template></template>
  </InventoryLink>
  <button v-for="action in available" :key="action" type="button" :class="action === 'restore' ? 'btn btn-primary btn-sm' : compact ? 'icon-btn' : 'btn'"
    :disabled="disabled" :title="actions[action].label"
    :aria-label="actions[action].label + ' ' + row.name + (row.kind === 'current' ? '' : ' on ' + row.label)"
    :data-testid="(row.kind === 'cluster' ? 'kube' : row.kind) + '-' + action" @click="$emit('change', action)">
    <Icon :name="actions[action].icon" :size="15" />
    <template v-if="!compact || action === 'restore'">{{ actions[action].label }}</template>
  </button>
  <button v-if="compact && row.kind === 'current'" class="icon-btn" :disabled="disabled"
    :aria-label="'Remove ' + row.name" title="Remove" @click="$emit('remove')"><Icon name="trash" :size="15" /></button>
  <InventoryLink v-if="row.kind !== 'cluster'" :row="row" class="icon-btn" :aria-label="'Open ' + row.name" title="Details">
    <Icon name="chevron" :size="15" />
  </InventoryLink>
</template>
