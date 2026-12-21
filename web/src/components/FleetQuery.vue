<script setup lang="ts">
import { scoped, remote } from '../api/target'
import { computed, ref, watch } from 'vue'
import { errorMessage, rpc } from '../api/client'
import type { ListRequest, ListResponse } from '../api/types'
import { listCommand } from '../lib/fleet'
import Dialog from './Dialog.vue'

const props = defineProps<{ open: boolean; query: ListRequest }>()
defineEmits<{ close: [] }>()
const command = computed(() => listCommand(props.query))
const body = computed(() => JSON.stringify(props.query, null, 2))
const busy = ref(false)
const feedback = ref('')
watch(() => props.open, () => { feedback.value = '' })

async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value)
    feedback.value = 'Copied to clipboard'
  } catch {
    feedback.value = 'Clipboard unavailable. Select the text and copy it manually.'
  }
}

async function download() {
  busy.value = true
  feedback.value = ''
  try {
    const result = await rpc<ListResponse>('Sandboxes', 'List', props.query)
    const rows = result.sandboxes ?? []
    const blob = new Blob([JSON.stringify(rows, null, 2)], { type: 'application/json' })
    const link = document.createElement('a')
    link.href = URL.createObjectURL(blob)
    link.download = 'sandboxes.json'
    link.click()
    setTimeout(() => URL.revokeObjectURL(link.href), 1000)
    feedback.value = `Exported ${rows.length} ${rows.length === 1 ? 'sandbox' : 'sandboxes'}`
  } catch (error) {
    feedback.value = errorMessage(error)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Dialog :open="open" title="CLI & API" description="Reuse your filters in the CLI or send them to the web API."
    :width="620" @close="$emit('close')">
    <div class="line">
      <h3>{{ remote ? 'Command for ' + remote.name : 'Local command' }}</h3>
      <button class="btn btn-sm" @click="copy(command)">Copy command</button>
    </div>
    <pre>{{ command }}</pre>
    <p class="muted">Add <code>--json</code> for records or <code>-q</code> for IDs only.</p>
    <div class="line">
      <h3>Request body</h3>
      <button class="btn btn-sm" @click="copy(body)">Copy JSON</button>
    </div>
    <code>POST {{ scoped('/api/v1/rpc/Sandboxes/List') }}</code>
    <pre>{{ body }}</pre>
    <p class="muted">Export runs a fresh query. The file includes workspace paths and port mappings.</p>
    <p role="status">{{ feedback }}</p>
    <template #footer>
      <button class="btn" @click="$emit('close')">Close</button>
      <button class="btn btn-primary" :disabled="busy" @click="download">
        {{ busy ? 'Exporting…' : 'Export JSON' }}
      </button>
    </template>
  </Dialog>
</template>

<style scoped>
.line { display:flex; align-items:center; justify-content:space-between; margin:12px 0 }
pre { padding:14px; background:var(--bg); border-radius:var(--radius); white-space:pre-wrap; overflow-wrap:anywhere }
p { font-size:var(--fs-sm) }
</style>
