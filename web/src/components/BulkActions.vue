<script setup lang="ts">
import { ref } from 'vue'
import { rpc } from '../api/client'
import type { Sandbox } from '../api/types'
import { confirm } from '../composables/useConfirm'

const props = defineProps<{ rows: Sandbox[] }>()
const selected = defineModel<string[]>('selected', { required: true })
const pending = defineModel<boolean>('pending', { required: true })
const actions = ['Start', 'Stop', 'Checkpoint'] as const
type Outcome = { id: string; ok: boolean; message?: string }
const results = ref<Outcome[]>([])
const operation = ref('')
const error = ref('')

async function execute(label: typeof actions[number]) {
  if (pending.value || !selected.value.length) return
  const ids = [...selected.value]
  const detail = ids.map(id => (props.rows.find(s => s.id === id)?.name || '') + ' (' + id + ')').join('\n')
  pending.value = true
  try {
    if (!await confirm({
      title: label + ' ' + ids.length + ' selected?',
      message: label === 'Checkpoint' ? 'Only stopped sandboxes can be checkpointed.' : 'Each sandbox will be handled independently.',
      detail, confirmLabel: label, danger: label === 'Stop',
    })) return
    operation.value = label
    results.value = []
    error.value = ''
    const response = await rpc<{ results: Outcome[] }>('Sandboxes', 'Bulk', { action: label.toLowerCase(), ids })
    results.value = response.results
    selected.value = selected.value.filter(id => response.results.some(r => r.id === id && !r.ok))
  } catch (e) {
    error.value = String(e) + ' Check sandbox state before retrying.'
  } finally {
    pending.value = false
  }
}
</script>

<template>
  <div v-if="selected.length || pending || results.length || error" class="bulk">
    <template v-if="selected.length">
      <strong>{{ selected.length }} selected (max 25)</strong>
      <button v-for="label in actions" :key="label" class="btn btn-sm" :disabled="pending" @click="execute(label)">{{ label }}</button>
      <button class="btn btn-sm" :disabled="pending" @click="selected = []">Clear selection</button>
    </template>
    <span v-if="pending" role="status">Bulk action pending…</span>
    <p v-if="error" role="alert">{{ error }}</p>
    <ul v-if="results.length" role="status">
      <li v-for="r in results" :key="r.id">{{ operation }} · {{ r.id }} · {{ r.ok ? 'Succeeded' : r.message || 'Failed' }}</li>
    </ul>
    <button v-if="error || results.length" class="btn btn-sm" @click="error = ''; results = []">Dismiss</button>
  </div>
</template>

<style scoped>
.bulk { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-block: 12px; }
ul { flex-basis: 100%; max-height: 12rem; overflow: auto; margin: 0; }
</style>
