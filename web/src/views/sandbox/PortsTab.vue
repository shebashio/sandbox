<script setup lang="ts">
import { remote } from '../../api/target'
import { computed, ref, watch } from 'vue'
import { errorMessage, rpc } from '../../api/client'
import type { PortsResponse, PublishedPort, Sandbox } from '../../api/types'
import DataTable from '../../components/DataTable.vue'
import EmptyState from '../../components/EmptyState.vue'
import Icon from '../../components/Icon.vue'
import type { Column } from '../../components/types'
import { useAction } from '../../composables/useAction'
import { confirm } from '../../composables/useConfirm'
import { useMe } from '../../composables/useMe'
import { portLabel, unpublishSpec } from '../../lib/ports'

const props = defineProps<{ sandbox: Sandbox }>()
const { hosted } = useMe()
const { run, isBusy } = useAction()

const ports = ref<PublishedPort[]>([])
const loaded = ref(false)
const error = ref<string | null>(null)
const spec = ref('')
const specError = ref<string | null>(null)

const ref_ = computed(() => props.sandbox.id || props.sandbox.name || '')

async function load() {
  try {
    const r = await rpc<PortsResponse>('Sandboxes', 'ListPorts', { sandbox: ref_.value })
    ports.value = r.ports ?? []
    error.value = null
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loaded.value = true
  }
}
watch(() => [ref_.value, props.sandbox.state, JSON.stringify(props.sandbox.ports ?? [])], load, { immediate: true })

const SPEC_RE = /^(?:(?:(?:\d{1,3}(?:\.\d{1,3}){3}):)?(?:\d{0,5}):)?\d{1,5}(?:\/tcp4?)?$/

async function publish() {
  const s = spec.value.trim()
  if (!SPEC_RE.test(s)) {
    specError.value = 'Use SANDBOX_PORT, HOST_PORT:SANDBOX_PORT or HOST_IP:HOST_PORT:SANDBOX_PORT.'
    return
  }
  specError.value = null
  const r = await run(
    'publish',
    () => rpc<PortsResponse>('Sandboxes', 'PublishPorts', { sandbox: ref_.value, specs: [s] }),
    (resp) => `Published ${(resp.ports ?? []).map(portLabel).join(', ') || s}`,
  )
  if (r.ok) {
    spec.value = ''
    await load()
  }
}

async function unpublish(p: PublishedPort) {
  const { spec: s, removes } = unpublishSpec(ports.value, p)
  const ok = await confirm({
    title: 'Unpublish port?',
    message: removes.length > 1 ? 'The host port was picked by the OS and is not bound now, so this removes every port with the same address and sandbox port:' : 'This stops forwarding:',
    detail: removes.join('\n'),
    confirmLabel: 'Unpublish',
    danger: true,
  })
  if (!ok) return
  const r = await run(`unpub:${s}`, () => rpc<PortsResponse>('Sandboxes', 'UnpublishPorts', { sandbox: ref_.value, specs: [s] }), 'Port unpublished')
  if (r.ok) await load()
}

const COLUMNS: Column[] = [
  { key: 'host', label: 'Host address' },
  { key: 'sandboxPort', label: 'Sandbox port', align: 'right', width: '120px' },
  { key: 'state', label: 'State', width: '120px' },
  { key: 'protocol', label: 'Protocol', width: '90px', wide: true },
  { key: 'actions', label: 'Actions', srOnly: true, width: '120px', align: 'right' },
]
const hostAddr = (p: PublishedPort) => `${p.hostIp || '127.0.0.1'}:${p.boundPort || p.hostPort || 'auto'}`
const linkFor = (p: PublishedPort) => {
  const port = p.boundPort || p.hostPort
  if (p.state !== 'active' || !port) return null
  const ip = !p.hostIp || p.hostIp === '0.0.0.0' ? '127.0.0.1' : p.hostIp
  return `http://${ip}:${port}/`
}
</script>

<template>
  <div class="ports">
    <form v-if="!hosted" class="publish card" novalidate @submit.prevent="publish">
      <div class="field grow">
        <label for="port-spec">Publish a port</label>
        <input
          id="port-spec"
          v-model="spec"
          class="input mono"
          placeholder="3000  or  8080:3000  or  0.0.0.0:8080:3000"
          autocomplete="off"
          spellcheck="false"
          :aria-invalid="!!specError"
        />
        <span v-if="specError" class="error">{{ specError }}</span>
        <span v-else class="hint">Listens on 127.0.0.1{{ remote ? ' on ' + remote.name : '' }} unless you name another address. The service must listen on 0.0.0.0 in the sandbox.</span>
      </div>
      <button type="submit" class="btn btn-primary" :disabled="!spec.trim() || isBusy('publish')">
        <Icon name="plus" :size="14" /> Publish
      </button>
    </form>
    <p v-else class="muted note">Publishing ports is not available on hosted Sandbox.</p>

    <p v-if="error" class="danger-text" role="alert">{{ error }}</p>
    <DataTable :columns="COLUMNS" :rows="ports" :row-key="(p: PublishedPort) => `${p.hostIp}:${p.hostPort}:${p.sandboxPort}:${p.boundPort}`" :loading="!loaded" label="Published ports" :fill="false">
      <template #cell-host="{ row }"><span class="mono text">{{ hostAddr(row) }}</span></template>
      <template #cell-sandboxPort="{ row }"><span class="mono">{{ row.sandboxPort }}</span></template>
      <template #cell-state="{ row }">
        <span :class="{ 'danger-text': row.state === 'failed' }" :title="row.error">{{ row.state || 'inactive' }}</span>
      </template>
      <template #cell-protocol="{ row }">{{ row.protocol || 'tcp4' }}</template>
      <template #cell-actions="{ row }">
        <div class="actions">
          <a v-if="!remote && linkFor(row)" :href="linkFor(row) ?? undefined" target="_blank" rel="noopener noreferrer" class="btn btn-sm btn-ghost">Open</a>
          <button v-if="!hosted" type="button" class="btn btn-sm" @click="unpublish(row)">Unpublish</button>
        </div>
      </template>
      <template #empty>
        <EmptyState icon="plug" title="No ports published" :text="remote ? 'Ports are published on ' + remote.name + '.' : hosted ? 'This sandbox has no published ports.' : 'Publish a port to reach a server running in the sandbox from this machine.'" />
      </template>
    </DataTable>
  </div>
</template>

<style scoped>
.ports {
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
}
.publish {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-3);
  padding: var(--sp-4);
}
.publish .btn {
  margin-top: 25px;
}
.grow {
  flex: 1;
}
.note {
  font-size: var(--fs-sm);
}
.text {
  color: var(--text);
}
.actions {
  display: flex;
  justify-content: flex-end;
  gap: 4px;
}
</style>
