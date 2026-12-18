<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { errorMessage, rpc } from '../api/client'
import type {
  ListSecretsResponse,
  RemoveSecretResponse,
  ServiceInfo,
  SetCustomSecretRequest,
  SetCustomSecretResponse,
  SetSecretRequest,
  SetSecretResponse,
  StoredSecret,
} from '../api/types'
import DataTable from '../components/DataTable.vue'
import Dialog from '../components/Dialog.vue'
import EmptyState from '../components/EmptyState.vue'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import type { Column } from '../components/types'
import { useAction } from '../composables/useAction'
import { confirm } from '../composables/useConfirm'
import { useStats } from '../composables/useStats'
import { toast } from '../composables/useToasts'

/** What every stored value is shown as: values never come back from the server. */
const MASK = '••••••'
const GLOBAL = 'global (all sandboxes)'

const { sandboxes } = useStats()
const { run, isBusy } = useAction()

const secrets = ref<StoredSecret[]>([])
const services = ref<ServiceInfo[]>([])
const loaded = ref(false)
const error = ref<string | null>(null)
const filter = ref('')

async function load() {
  try {
    const r = await rpc<ListSecretsResponse>('Secrets', 'List', {})
    secrets.value = [...(r.secrets ?? [])].sort(
      (a, b) =>
        Number(!!a.sandboxId) - Number(!!b.sandboxId) ||
        (a.sandboxName ?? '').localeCompare(b.sandboxName ?? '') ||
        (a.service ?? '').localeCompare(b.service ?? ''),
    )
    services.value = r.services ?? []
    error.value = null
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loaded.value = true
  }
}
void load()

const scopeLabel = (s: StoredSecret) => (s.sandboxId ? s.sandboxName || s.sandboxId : GLOBAL)
const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  if (!q) return secrets.value
  return secrets.value.filter((s) =>
    [scopeLabel(s), s.service, ...(s.env ?? []), ...(s.hosts ?? [])].some((f) => (f ?? '').toLowerCase().includes(q)),
  )
})

const COLUMNS: Column[] = [
  { key: 'scope', label: 'Scope', width: '200px' },
  { key: 'service', label: 'Service' },
  { key: 'value', label: 'Value', width: '110px' },
  { key: 'env', label: 'Env in sandbox', wide: true },
  { key: 'hosts', label: 'Sent only to', wide: true },
  { key: 'actions', label: 'Actions', srOnly: true, width: '130px', align: 'right' },
]

async function remove(s: StoredSecret) {
  const ok = await confirm({
    title: 'Remove secret?',
    message: `The stored value for ${s.service} (${scopeLabel(s)}) is deleted. Sandboxes keep the placeholder, but the gateway stops sending the value.`,
    detail: `${s.service} · ${scopeLabel(s)}`,
    confirmLabel: 'Remove secret',
    danger: true,
  })
  if (!ok) return
  const body: { service: string; sandbox?: string } = { service: s.service ?? '' }
  if (s.sandboxId) body.sandbox = s.sandboxId
  const r = await run(`rm:${s.service}:${s.sandboxId}`, () => rpc<RemoveSecretResponse>('Secrets', 'Remove', body), `Removed ${s.service}`)
  if (r.ok) await load()
}

// ---- Store form. The value never enters reactive state: it is read from
// the password input at submit and the input is cleared right after. ----

const CUSTOM_PREFIX = 'custom:'
const open = ref(false)
const editing = ref(false)
const tried = ref(false)
const valueInput = ref<HTMLInputElement | null>(null)
const form = reactive({
  kind: 'service' as 'service' | 'custom',
  service: '',
  sandbox: '',
  env: '',
  hosts: '',
  headers: '',
  force: false,
})

function openForm(edit?: StoredSecret) {
  tried.value = false
  editing.value = !!edit
  form.sandbox = edit?.sandboxId ?? ''
  form.force = !!edit
  if (edit?.custom) {
    form.kind = 'custom'
    form.env = (edit.service ?? '').slice(CUSTOM_PREFIX.length) || (edit.env?.[0] ?? '')
    form.hosts = (edit.hosts ?? []).join(', ')
    form.headers = edit.defaultHeaders ? '' : (edit.headers ?? []).join(', ')
    form.service = ''
  } else {
    form.kind = 'service'
    form.service = edit?.service ?? services.value[0]?.name ?? ''
    form.env = ''
    form.hosts = ''
    form.headers = ''
  }
  open.value = true
}
function closeForm() {
  if (valueInput.value) valueInput.value.value = ''
  open.value = false
}

const splitList = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
const ENV_RE = /^[A-Za-z_][A-Za-z0-9_]*$/
const HOST_RE = /^(\*\*?\.)?[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$/
const HEADER_RE = /^[A-Za-z0-9-]+$/
const formErrors = computed(() => {
  const e: Partial<Record<'service' | 'env' | 'hosts' | 'headers', string>> = {}
  if (form.kind === 'service') {
    if (!form.service) e.service = 'Choose a service.'
  } else {
    if (!ENV_RE.test(form.env)) e.env = 'An environment variable name, e.g. ACME_TOKEN.'
    const hosts = splitList(form.hosts)
    if (!hosts.length) e.hosts = 'At least one host the value may be sent to.'
    else if (hosts.some((h) => !HOST_RE.test(h))) e.hosts = 'Hosts like api.example.com, *.example.com or **.example.com.'
    if (splitList(form.headers).some((h) => !HEADER_RE.test(h))) e.headers = 'Header names only, e.g. Authorization, X-Api-Key.'
  }
  return e
})
const valueError = ref<string | null>(null)
const serviceInfo = computed(() => services.value.find((s) => s.name === form.service))

async function submit() {
  tried.value = true
  const input = valueInput.value
  if (!input || Object.keys(formErrors.value).length) return
  const min = form.kind === 'custom' ? 8 : 1
  if (input.value.length < min) {
    valueError.value = form.kind === 'custom' ? 'At least 8 characters.' : 'Enter the value.'
    return
  }
  valueError.value = null
  let call: () => Promise<SetSecretResponse | SetCustomSecretResponse>
  const label = form.kind === 'custom' ? `custom:${form.env}` : form.service
  if (form.kind === 'service') {
    const body: SetSecretRequest = { service: form.service, value: input.value }
    if (form.sandbox) body.sandbox = form.sandbox
    if (form.force) body.force = true
    call = () => rpc<SetSecretResponse>('Secrets', 'Set', body)
  } else {
    const body: SetCustomSecretRequest = { env: form.env, hosts: splitList(form.hosts), value: input.value }
    const headers = splitList(form.headers)
    if (headers.length) body.headers = headers
    if (form.sandbox) body.sandbox = form.sandbox
    if (form.force) body.force = true
    call = () => rpc<SetCustomSecretResponse>('Secrets', 'SetCustom', body)
  }
  // The request owns the value now; drop it from the page.
  input.value = ''
  const r = await run('store', call, (resp) => `${resp.replaced ? 'Replaced' : 'Stored'} ${label}`)
  if (!r.ok) return
  const custom = r.value as SetCustomSecretResponse
  if (custom.blocked?.length) {
    toast(`The network policy blocks ${custom.blocked.join(', ')} for this scope: the value is not sent there until allowed.`, 'info')
  }
  open.value = false
  await load()
}
</script>

<template>
  <section class="view" aria-labelledby="sec-title">
    <PageHeader heading-id="sec-title" title="Secrets" subtitle="Credentials kept on the host. Sandboxes see a placeholder; the gateway sends the real value only to the hosts named.">
      <FilterInput v-model="filter" placeholder="Filter secrets" label="Filter secrets" />
      <button type="button" class="btn btn-accent" @click="openForm()"><Icon name="plus" :size="15" /> Add secret</button>
    </PageHeader>
    <p v-if="error" class="danger-text" role="alert">{{ error }}</p>

    <DataTable :columns="COLUMNS" :rows="rows" :row-key="(s: StoredSecret) => `${s.service}|${s.sandboxId ?? ''}`" :loading="!loaded" label="Stored secrets">
      <template #cell-scope="{ row }"><span :class="row.sandboxId ? 'text' : 'muted'">{{ scopeLabel(row) }}</span></template>
      <template #cell-service="{ row }">
        <span class="text svc">{{ row.service }}</span>
        <span v-if="row.custom && row.placeholder" class="mono ph" title="What the sandbox sees in place of the value">{{ row.placeholder }}</span>
      </template>
      <template #cell-value><span class="mask" aria-label="Value hidden">{{ MASK }}</span></template>
      <template #cell-env="{ row }"><span class="mono small">{{ (row.env ?? []).join(', ') || '—' }}</span></template>
      <template #cell-hosts="{ row }">
        <span class="mono small ellipsis hosts" :title="(row.hosts ?? []).join(', ')">{{ (row.hosts ?? []).join(', ') || '—' }}</span>
        <span v-if="row.custom" class="hdrs muted">headers: {{ row.defaultHeaders ? 'default set' : (row.headers ?? []).join(', ') }}</span>
      </template>
      <template #cell-actions="{ row }">
        <div class="actions">
          <button type="button" class="btn btn-sm btn-ghost" @click="openForm(row)">Replace</button>
          <button type="button" class="icon-btn" :disabled="isBusy(`rm:${row.service}:${row.sandboxId}`)" :aria-label="`Remove secret ${row.service}`" title="Remove" @click="remove(row)">
            <Icon name="trash" :size="14" />
          </button>
        </div>
      </template>
      <template #empty>
        <EmptyState
          icon="secrets"
          :title="secrets.length ? 'No secrets match' : 'No secrets stored'"
          :text="secrets.length ? 'Try another filter.' : 'Store an API key once on the host; agents use it without ever seeing it.'"
        >
          <button v-if="!secrets.length" type="button" class="btn" @click="openForm()">Add secret</button>
        </EmptyState>
      </template>
    </DataTable>

    <Dialog :open="open" :title="editing ? 'Replace secret' : 'Store a secret'" description="The value is sent to the server once and is never shown again." :width="560" @close="closeForm">
      <form id="secret-form" class="form" novalidate autocomplete="off" @submit.prevent="submit">
        <div v-if="!editing" class="segmented" role="radiogroup" aria-label="Kind of secret">
          <button type="button" role="radio" :aria-checked="form.kind === 'service'" @click="form.kind = 'service'">Service</button>
          <button type="button" role="radio" :aria-checked="form.kind === 'custom'" @click="form.kind = 'custom'">Custom</button>
        </div>

        <div class="form-grid">
          <div v-if="form.kind === 'service'" class="field">
            <label for="sec-service">Service</label>
            <select id="sec-service" v-model="form.service" class="select" :disabled="editing">
              <option v-for="s in services" :key="s.name" :value="s.name">{{ s.name }}</option>
            </select>
            <span v-if="tried && formErrors.service" class="error">{{ formErrors.service }}</span>
            <span v-else-if="serviceInfo" class="hint">Sent only to {{ (serviceInfo.hosts ?? []).join(', ') }}</span>
          </div>
          <div v-else class="field">
            <label for="sec-env">Environment variable</label>
            <input id="sec-env" v-model="form.env" class="input mono" placeholder="ACME_TOKEN" spellcheck="false" :disabled="editing" :aria-invalid="tried && !!formErrors.env" />
            <span v-if="tried && formErrors.env" class="error">{{ formErrors.env }}</span>
            <span v-else class="hint">Holds the placeholder inside the sandbox.</span>
          </div>
          <div class="field">
            <label for="sec-scope">Scope</label>
            <select id="sec-scope" v-model="form.sandbox" class="select" :disabled="editing">
              <option value="">Global (all sandboxes)</option>
              <option v-for="s in sandboxes" :key="s.id" :value="s.id">{{ s.name }}</option>
            </select>
          </div>
          <template v-if="form.kind === 'custom'">
            <div class="field span-2">
              <label for="sec-hosts">Sent only to</label>
              <input id="sec-hosts" v-model="form.hosts" class="input mono" placeholder="api.example.com, *.example.com" spellcheck="false" :aria-invalid="tried && !!formErrors.hosts" />
              <span v-if="tried && formErrors.hosts" class="error">{{ formErrors.hosts }}</span>
              <span v-else class="hint">*.host is one label under it; **.host any depth.</span>
            </div>
            <div class="field span-2">
              <label for="sec-headers">Headers <span class="muted">(optional)</span></label>
              <input id="sec-headers" v-model="form.headers" class="input mono" placeholder="Authorization, X-Api-Key" spellcheck="false" :aria-invalid="tried && !!formErrors.headers" />
              <span v-if="tried && formErrors.headers" class="error">{{ formErrors.headers }}</span>
              <span v-else class="hint">Empty uses the default set (Authorization, X-Api-Key, …).</span>
            </div>
          </template>
          <div class="field span-2">
            <label for="sec-value">Value</label>
            <input
              id="sec-value"
              ref="valueInput"
              type="password"
              class="input mono"
              autocomplete="new-password"
              spellcheck="false"
              data-lpignore="true"
              :aria-invalid="!!valueError"
            />
            <span v-if="valueError" class="error">{{ valueError }}</span>
            <span v-else class="hint">Write-only: it cannot be read back here or anywhere else.</span>
          </div>
          <label v-if="!editing" class="check span-2">
            <input v-model="form.force" type="checkbox" /> Replace a value already stored for this {{ form.kind === 'custom' ? 'variable' : 'service' }} and scope
          </label>
        </div>
      </form>
      <template #footer>
        <button type="button" class="btn" @click="closeForm">Cancel</button>
        <button type="submit" form="secret-form" class="btn btn-primary" :disabled="isBusy('store')">{{ editing ? 'Replace' : 'Store' }} secret</button>
      </template>
    </Dialog>
  </section>
</template>

<style scoped>
.view {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
.text {
  color: var(--text);
}
.svc {
  display: block;
  font-weight: 600;
}
.ph,
.hdrs {
  display: block;
  font-size: var(--fs-xs);
  color: var(--muted);
}
.mask {
  letter-spacing: 0.1em;
  color: var(--muted);
}
.small {
  font-size: var(--fs-xs);
}
.hosts {
  display: inline-block;
  max-width: 300px;
  vertical-align: middle;
}
.actions {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 2px;
}
.form {
  display: flex;
  flex-direction: column;
  gap: var(--sp-5);
}
.segmented {
  align-self: flex-start;
}
</style>
