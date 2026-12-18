<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { errorMessage, rpc } from '../../api/client'
import { num, unixSeconds } from '../../api/proto'
import type { Checkpoint, ListCheckpointsResponse, Sandbox } from '../../api/types'
import DataTable from '../../components/DataTable.vue'
import EmptyState from '../../components/EmptyState.vue'
import Icon from '../../components/Icon.vue'
import RelTime from '../../components/RelTime.vue'
import type { Column } from '../../components/types'
import { useAction } from '../../composables/useAction'
import { confirm } from '../../composables/useConfirm'
import { bytes } from '../../lib/format'

const props = defineProps<{ sandbox: Sandbox }>()
const { run, isBusy } = useAction()

const list = ref<Checkpoint[]>([])
const loaded = ref(false)
const error = ref<string | null>(null)
const label = ref('')

const target = computed(() => props.sandbox.id || props.sandbox.name || '')
const stopped = computed(() => props.sandbox.state === 'STATE_STOPPED' || props.sandbox.state === 'STATE_CREATED')
const labelError = computed(() => {
  if (/[\u0000-\u001f\u007f]/.test(label.value)) return 'No control characters.'
  if (label.value.length > 200) return 'At most 200 characters.'
  return null
})

async function load() {
  try {
    const r = await rpc<ListCheckpointsResponse>('Sandboxes', 'ListCheckpoints', { sandbox: target.value })
    list.value = [...(r.checkpoints ?? [])].reverse()
    error.value = null
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loaded.value = true
  }
}
watch(target, load, { immediate: true })

const name = (c: Checkpoint) => (c.label ? `“${c.label}” (${c.id})` : (c.id ?? ''))

async function create() {
  if (labelError.value) return
  const body: { sandbox: string; label?: string } = { sandbox: target.value }
  if (label.value.trim()) body.label = label.value.trim()
  const r = await run('create', () => rpc<Checkpoint>('Sandboxes', 'CreateCheckpoint', body), (c) => `Checkpoint ${name(c)} created`)
  if (r.ok) {
    label.value = ''
    await load()
  }
}

async function restore(c: Checkpoint) {
  const ok = await confirm({
    title: 'Restore checkpoint?',
    message: `${props.sandbox.name}'s root disk, state disk${c.vmState ? ' and saved VM' : ''} are replaced with the checkpoint's. Changes since it was taken are lost (a mounted workspace on the host is not touched). The checkpoint stays.`,
    detail: name(c),
    confirmLabel: 'Restore',
    danger: true,
  })
  if (!ok) return
  await run(`restore:${c.id}`, () => rpc<Checkpoint>('Sandboxes', 'RestoreCheckpoint', { sandbox: target.value, checkpoint: c.id ?? '' }), `Restored ${name(c)}`)
}

async function remove(c: Checkpoint) {
  const ok = await confirm({
    title: 'Delete checkpoint?',
    message: 'The checkpoint is deleted for good. The sandbox itself is not changed.',
    detail: name(c),
    confirmLabel: 'Delete checkpoint',
    danger: true,
  })
  if (!ok) return
  const r = await run(`rm:${c.id}`, () => rpc<Checkpoint>('Sandboxes', 'RemoveCheckpoint', { sandbox: target.value, checkpoint: c.id ?? '' }), `Deleted ${name(c)}`)
  if (r.ok) await load()
}

const COLUMNS: Column[] = [
  { key: 'id', label: 'ID', width: '110px' },
  { key: 'label', label: 'Label' },
  { key: 'created', label: 'Created', width: '120px' },
  { key: 'size', label: 'Size', width: '100px', align: 'right', wide: true },
  { key: 'vm', label: 'Saved VM', width: '100px', wide: true },
  { key: 'actions', label: 'Actions', srOnly: true, width: '180px', align: 'right' },
]
</script>

<template>
  <div class="cps">
    <div class="explain" :class="{ warn: !stopped }">
      <Icon :name="stopped ? 'info' : 'lock'" :size="15" />
      <p>
        A checkpoint is an instant copy-on-write snapshot of the sandbox's disks (and its saved VM, when it has one) to roll back to.
        <strong v-if="!stopped">Stop the sandbox to create or restore one.</strong>
      </p>
    </div>

    <form class="create card" novalidate @submit.prevent="create">
      <div class="field grow">
        <label for="cp-label">Label <span class="muted">(optional)</span></label>
        <input
          id="cp-label"
          v-model="label"
          class="input"
          placeholder="before refactor"
          maxlength="200"
          autocomplete="off"
          :disabled="!stopped"
          :aria-invalid="!!labelError"
        />
        <span v-if="labelError" class="error">{{ labelError }}</span>
      </div>
      <button type="submit" class="btn btn-primary" :disabled="!stopped || isBusy('create') || !!labelError">
        <Icon name="camera" :size="14" /> {{ isBusy('create') ? 'Creating…' : 'Create checkpoint' }}
      </button>
    </form>

    <p v-if="error" class="danger-text" role="alert">{{ error }}</p>
    <DataTable :columns="COLUMNS" :rows="list" :row-key="(c: Checkpoint) => c.id ?? ''" :loading="!loaded" label="Checkpoints, newest first" :fill="false">
      <template #cell-id="{ row }"><span class="mono">{{ row.id }}</span></template>
      <template #cell-label="{ row }"><span class="text">{{ row.label || '—' }}</span></template>
      <template #cell-created="{ row }"><RelTime :at="unixSeconds(row.createdAtUnix)" /></template>
      <template #cell-size="{ row }"><span title="Blocks shared with the sandbox count too: the real cost is at most this.">{{ bytes(num(row.sizeBytes)) }}</span></template>
      <template #cell-vm="{ row }">{{ row.vmState ? 'yes' : 'no' }}</template>
      <template #cell-actions="{ row }">
        <div class="actions">
          <button type="button" class="btn btn-sm" :disabled="!stopped || isBusy(`restore:${row.id}`)" :title="stopped ? 'Restore' : 'Stop the sandbox first'" @click="restore(row)">
            <Icon name="restore" :size="13" /> Restore
          </button>
          <button type="button" class="icon-btn" :disabled="isBusy(`rm:${row.id}`)" :aria-label="`Delete checkpoint ${row.id}`" title="Delete" @click="remove(row)">
            <Icon name="trash" :size="14" />
          </button>
        </div>
      </template>
      <template #empty>
        <EmptyState icon="camera" title="No checkpoints" text="Take one before letting an agent loose on a big change." />
      </template>
    </DataTable>
  </div>
</template>

<style scoped>
.cps {
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
}
.explain {
  display: flex;
  gap: 10px;
  align-items: flex-start;
  color: var(--text-2);
  font-size: var(--fs-sm);
}
.explain svg {
  margin-top: 2px;
  flex: none;
}
.explain.warn svg,
.explain.warn strong {
  color: var(--amber);
}
.create {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-3);
  padding: var(--sp-4);
}
.create .btn {
  margin-top: 25px;
}
.grow {
  flex: 1;
}
.text {
  color: var(--text);
}
.actions {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 4px;
}
</style>
