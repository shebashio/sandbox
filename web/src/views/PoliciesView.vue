<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { rpc } from '../api/client'
import type { CheckPolicyResponse, DeletePolicyResponse, NamedPolicy, UsePolicyResponse } from '../api/types'
import DataTable from '../components/DataTable.vue'
import Dialog from '../components/Dialog.vue'
import EmptyState from '../components/EmptyState.vue'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import type { Column } from '../components/types'
import { useAction } from '../composables/useAction'
import { confirm } from '../composables/useConfirm'
import { usePolicies } from '../composables/usePolicies'
import { useStats } from '../composables/useStats'

const router = useRouter()
const { policies, loaded, error, refresh, defaultPolicy } = usePolicies()
const { sandboxes } = useStats()
const { run, isBusy } = useAction()
void refresh()

const filter = ref('')
const rows = computed(() => {
  const q = filter.value.trim().toLowerCase()
  if (!q) return policies.value
  return policies.value.filter((p) =>
    [p.name, p.builtin ? 'built-in' : 'custom', p.from, ...(p.sandboxes ?? [])].some((f) => (f ?? '').toLowerCase().includes(q)),
  )
})

const COLUMNS: Column[] = [
  { key: 'name', label: 'Name' },
  { key: 'kind', label: 'Kind', width: '100px' },
  { key: 'from', label: 'From', width: '130px', wide: true },
  { key: 'rules', label: 'Rules', width: '80px', align: 'right' },
  { key: 'usedBy', label: 'Used by', wide: true },
  { key: 'default', label: 'Default', width: '90px' },
  { key: 'actions', label: 'Actions', srOnly: true, width: '180px', align: 'right' },
]

function open(p: NamedPolicy) {
  void router.push({ name: 'policy', params: { name: p.name ?? '' } })
}

async function makeDefault(p: NamedPolicy) {
  const ok = await confirm({
    title: `Make ${p.name} the default?`,
    message: 'Sandboxes made from now on without a policy, and those never given one, will use it from their next connection.',
    detail: p.name ?? '',
    confirmLabel: 'Make default',
  })
  if (!ok) return
  const r = await run(`default:${p.name}`, () => rpc<UsePolicyResponse>('Policies', 'UsePolicy', { name: p.name ?? '', default: true }), (resp) =>
    `${p.name} is the default${resp.previous ? ` (was ${resp.previous})` : ''}`,
  )
  if (r.ok) await refresh()
}

const deletable = (p: NamedPolicy) => !p.builtin && !p.default && !(p.sandboxes?.length)
async function remove(p: NamedPolicy) {
  const ok = await confirm({
    title: `Delete policy ${p.name}?`,
    message: 'Its rules are deleted. This cannot be undone.',
    detail: p.name ?? '',
    confirmLabel: 'Delete policy',
    danger: true,
  })
  if (!ok) return
  const r = await run(`rm:${p.name}`, () => rpc<DeletePolicyResponse>('Policies', 'DeletePolicy', { name: p.name ?? '' }), `Deleted ${p.name}`)
  if (r.ok) await refresh()
}

// Create
const creating = ref(false)
const form = reactive({ name: '', from: '' })
const createTried = ref(false)
const NAME_RE = /^[a-z0-9-]{1,32}$/
const nameError = computed(() => {
  if (!NAME_RE.test(form.name)) return 'Lowercase letters, digits and dashes, 1–32 characters.'
  if (policies.value.some((p) => p.name === form.name)) return 'A policy with this name exists.'
  return null
})
function openCreate(from?: string) {
  form.name = ''
  form.from = from ?? defaultPolicy.value?.name ?? policies.value[0]?.name ?? 'balanced'
  createTried.value = false
  creating.value = true
}
async function create() {
  createTried.value = true
  if (nameError.value || !form.from) return
  const r = await run('create', () => rpc<NamedPolicy>('Policies', 'CreatePolicy', { name: form.name, from: form.from }), (p) => `Created ${p.name ?? form.name} from ${form.from}`)
  if (r.ok) {
    creating.value = false
    await refresh()
    void router.push({ name: 'policy', params: { name: r.value.name ?? form.name } })
  }
}

// Check
const check = reactive({ target: '', sandbox: '' })
const checkResult = ref<CheckPolicyResponse | null>(null)
async function runCheck() {
  if (!check.target.trim()) return
  checkResult.value = null
  const body: { target: string; sandbox?: string } = { target: check.target.trim() }
  if (check.sandbox) body.sandbox = check.sandbox
  const r = await run('check', () => rpc<CheckPolicyResponse>('Policies', 'Check', body))
  if (r.ok) checkResult.value = r.value
}
</script>

<template>
  <section class="view" aria-labelledby="pol-title">
    <PageHeader heading-id="pol-title" title="Policies" subtitle="Deny by default. Each sandbox follows one named policy, plus rules of its own.">
      <FilterInput v-model="filter" placeholder="Filter policies" label="Filter policies" />
      <button type="button" class="btn btn-accent" @click="openCreate()"><Icon name="plus" :size="15" /> New policy</button>
    </PageHeader>

    <p v-if="loaded && !defaultPolicy && policies.length" class="banner" role="status">
      <Icon name="alert" :size="15" /> No default policy: sandboxes not given one have no network. Make one the default below.
    </p>
    <p v-if="error" class="danger-text" role="alert">{{ error }}</p>

    <DataTable
      :columns="COLUMNS"
      :rows="rows"
      :row-key="(p: NamedPolicy) => p.name ?? ''"
      :loading="!loaded"
      label="Egress policies"
      clickable
      :fill="false"
      @row-click="open"
    >
      <template #cell-name="{ row }"><span class="name">{{ row.name }}</span></template>
      <template #cell-kind="{ row }">
        <span v-if="row.builtin" class="kind"><Icon name="lock" :size="12" /> built-in</span>
        <span v-else class="kind">custom</span>
      </template>
      <template #cell-from="{ row }">{{ row.from || '—' }}</template>
      <template #cell-rules="{ row }">{{ row.ruleCount ?? 0 }}</template>
      <template #cell-usedBy="{ row }">
        <span v-if="row.sandboxes?.length" class="ellipsis users" :title="row.sandboxes.join(', ')">{{ row.sandboxes.join(', ') }}</span>
        <span v-else class="muted">—</span>
      </template>
      <template #cell-default="{ row }"><span v-if="row.default" class="pill pill-solid">default</span></template>
      <template #cell-actions="{ row }">
        <div class="actions">
          <button v-if="!row.default" type="button" class="btn btn-sm btn-ghost" :disabled="isBusy(`default:${row.name}`)" @click="makeDefault(row)">Make default</button>
          <button type="button" class="icon-btn" :aria-label="`Copy ${row.name}`" title="Copy into a new policy" @click="openCreate(row.name)">
            <Icon name="plus" :size="14" />
          </button>
          <button
            type="button"
            class="icon-btn"
            :disabled="!deletable(row) || isBusy(`rm:${row.name}`)"
            :aria-label="`Delete ${row.name}`"
            :title="row.builtin ? 'Built-in policies cannot be deleted' : row.default ? 'The default cannot be deleted' : row.sandboxes?.length ? 'In use by sandboxes' : 'Delete'"
            @click="remove(row)"
          >
            <Icon name="trash" :size="14" />
          </button>
        </div>
      </template>
      <template #empty>
        <EmptyState icon="policies" title="No policies match" :text="`Nothing matches “${filter}”.`" />
      </template>
    </DataTable>

    <section class="card card-pad check-card" aria-labelledby="check-title">
      <h2 id="check-title">Check a destination</h2>
      <p class="muted sub">What the policy says about one host or address. The port defaults to 443.</p>
      <form class="check-form" @submit.prevent="runCheck">
        <div class="field grow">
          <label for="check-target">Host[:port]</label>
          <input id="check-target" v-model="check.target" class="input mono" placeholder="api.github.com:443" autocomplete="off" spellcheck="false" />
        </div>
        <div class="field">
          <label for="check-sb">As seen by</label>
          <select id="check-sb" v-model="check.sandbox" class="select">
            <option value="">The default policy</option>
            <option v-for="s in sandboxes" :key="s.id" :value="s.id">{{ s.name }}</option>
          </select>
        </div>
        <button type="submit" class="btn btn-primary" :disabled="!check.target.trim() || isBusy('check')">Check</button>
      </form>
      <div v-if="checkResult" class="result" :class="{ denied: !checkResult.allowed }" role="status" aria-live="polite">
        <Icon :name="checkResult.allowed ? 'check' : 'x'" :size="18" />
        <div>
          <p class="verdict">
            {{ checkResult.allowed ? 'Allowed' : 'Blocked' }}
            <span class="mono muted">{{ checkResult.destination }}{{ checkResult.port ? `:${checkResult.port}` : '' }}</span>
          </p>
          <p class="muted">
            <template v-if="checkResult.rule">
              By rule <span class="mono">{{ checkResult.rule.id }}</span>:
              {{ checkResult.rule.decision === 'DECISION_DENY' ? 'deny' : 'allow' }} <span class="mono">{{ checkResult.rule.resource }}</span>.
            </template>
            {{ checkResult.reason }}
          </p>
        </div>
      </div>
    </section>

    <Dialog :open="creating" title="New policy" description="A custom policy starts as a copy of every rule another has now." :width="460" @close="creating = false">
      <form id="new-policy" class="form" novalidate @submit.prevent="create">
        <div class="field">
          <label for="np-name">Name</label>
          <input id="np-name" v-model="form.name" class="input mono" placeholder="work" maxlength="32" autocomplete="off" spellcheck="false" :aria-invalid="createTried && !!nameError" />
          <span v-if="createTried && nameError" class="error">{{ nameError }}</span>
          <span v-else class="hint">Lowercase letters, digits and dashes.</span>
        </div>
        <div class="field">
          <label for="np-from">Copy of</label>
          <select id="np-from" v-model="form.from" class="select">
            <option v-for="p in policies" :key="p.name" :value="p.name">{{ p.name }}{{ p.builtin ? ' · built-in' : '' }}</option>
          </select>
        </div>
      </form>
      <template #footer>
        <button type="button" class="btn" @click="creating = false">Cancel</button>
        <button type="submit" form="new-policy" class="btn btn-primary" :disabled="isBusy('create')">Create policy</button>
      </template>
    </Dialog>
  </section>
</template>

<style scoped>
.view {
  display: flex;
  flex-direction: column;
  gap: var(--sp-5);
}
.view > :deep(.page-head) {
  margin-bottom: 0;
}
.name {
  color: var(--text);
  font-weight: 600;
}
.kind {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}
.users {
  display: inline-block;
  max-width: 320px;
  vertical-align: middle;
}
.actions {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 2px;
}
.banner {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 12px;
  border: 1px solid rgba(232, 180, 90, 0.4);
  border-radius: var(--radius);
  color: var(--amber);
  font-size: var(--fs-sm);
}
.sub {
  margin: 4px 0 var(--sp-4);
  font-size: var(--fs-sm);
}
.check-form {
  display: flex;
  align-items: flex-end;
  gap: var(--sp-3);
  flex-wrap: wrap;
}
.grow {
  flex: 1 1 260px;
}
.result {
  display: flex;
  gap: 12px;
  margin-top: var(--sp-4);
  padding: 12px 14px;
  border: 1px solid var(--rule-strong);
  border-radius: var(--radius);
  font-size: var(--fs-sm);
}
.result.denied {
  border-color: rgba(255, 95, 86, 0.5);
}
.result.denied > svg {
  color: var(--red);
}
.verdict {
  font-weight: 600;
  display: flex;
  gap: 10px;
}
.form {
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
}
</style>
