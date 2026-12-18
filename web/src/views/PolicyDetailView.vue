<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { RouterLink, useRouter } from 'vue-router'
import { ApiError, errorMessage, rpc } from '../api/client'
import type { AddRulesResponse, DeletePolicyResponse, Policy, PolicyRule, RemoveRulesResponse, UsePolicyResponse } from '../api/types'
import DataTable from '../components/DataTable.vue'
import EmptyState from '../components/EmptyState.vue'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import type { Column } from '../components/types'
import { useAction } from '../composables/useAction'
import { confirm } from '../composables/useConfirm'
import { usePolicies } from '../composables/usePolicies'

const props = defineProps<{ name: string }>()
const router = useRouter()
const { named, refresh } = usePolicies()
const { run, isBusy } = useAction()

const policy = ref<Policy | null>(null)
const missing = ref(false)
const error = ref<string | null>(null)
const filter = ref('')

async function load() {
  try {
    policy.value = await rpc<Policy>('Policies', 'Get', { policy: props.name })
    error.value = null
    missing.value = false
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) missing.value = true
    else error.value = errorMessage(e)
  }
}
watch(() => props.name, load, { immediate: true })

const info = computed(() => named(props.name))
const builtin = computed(() => policy.value?.builtin ?? info.value?.builtin ?? false)
const isDefault = computed(() => info.value?.default ?? policy.value?.default === props.name)

const rules = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const all = policy.value?.rules ?? []
  if (!q) return all
  return all.filter((r) =>
    [r.id, r.resource, r.origin, r.decision === 'DECISION_DENY' ? 'deny' : 'allow'].some((f) => (f ?? '').toLowerCase().includes(q)),
  )
})

const COLUMNS: Column[] = [
  { key: 'id', label: 'ID', width: '110px' },
  { key: 'decision', label: 'Decision', width: '100px' },
  { key: 'resource', label: 'Resource' },
  { key: 'origin', label: 'Origin', width: '110px', wide: true },
  { key: 'scope', label: 'Scope', width: '180px', wide: true },
  { key: 'actions', label: 'Actions', srOnly: true, width: '60px', align: 'right' },
]
const scope = (r: PolicyRule) => (r.sandboxId ? r.sandboxName || r.sandboxId : r.policy ? `policy ${r.policy}` : 'global (all sandboxes)')

// Add rules
const add = reactive({ decision: 'DECISION_ALLOW' as 'DECISION_ALLOW' | 'DECISION_DENY', resources: '' })
const addError = ref<string | null>(null)
const RESOURCE_RE = /^(\*\*|(\*\*?\.)?[A-Za-z0-9_.-]+|\[[0-9a-fA-F:.]+\]|[0-9a-fA-F:.]+\/\d{1,3})(:\d{1,5})?$/
async function addRules() {
  const list = add.resources
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  if (!list.length) return
  const bad = list.find((r) => !RESOURCE_RE.test(r))
  if (bad) {
    addError.value = `“${bad}” is not a host, *.host, **.host, IP, CIDR or **, with an optional :port.`
    return
  }
  addError.value = null
  const r = await run(
    'add',
    () => rpc<AddRulesResponse>('Policies', 'AddRules', { decision: add.decision, resources: list, policy: props.name }),
    (resp) => `Added ${resp.rules?.length ?? list.length} rule${(resp.rules?.length ?? list.length) === 1 ? '' : 's'} to ${props.name}`,
  )
  if (r.ok) {
    add.resources = ''
    await Promise.all([load(), refresh()])
  }
}

async function removeRule(r: PolicyRule) {
  const ok = await confirm({
    title: 'Remove rule?',
    message: `Remove this rule from ${props.name}. It applies to the next lookup and connection of every sandbox using it.`,
    detail: `${r.id}: ${r.decision === 'DECISION_DENY' ? 'deny' : 'allow'} ${r.resource}`,
    confirmLabel: 'Remove rule',
    danger: true,
  })
  if (!ok) return
  const res = await run(`rm:${r.id}`, () => rpc<RemoveRulesResponse>('Policies', 'RemoveRules', { id: r.id ?? '', policy: props.name }), `Removed ${r.resource}`)
  if (res.ok) await Promise.all([load(), refresh()])
}

async function makeDefault() {
  const ok = await confirm({
    title: `Make ${props.name} the default?`,
    message: 'Sandboxes made from now on without a policy, and those never given one, will use it.',
    confirmLabel: 'Make default',
  })
  if (!ok) return
  const r = await run('default', () => rpc<UsePolicyResponse>('Policies', 'UsePolicy', { name: props.name, default: true }), `${props.name} is the default`)
  if (r.ok) await Promise.all([load(), refresh()])
}

async function remove() {
  const ok = await confirm({
    title: `Delete policy ${props.name}?`,
    message: 'Its rules are deleted. This cannot be undone.',
    detail: props.name,
    confirmLabel: 'Delete policy',
    danger: true,
  })
  if (!ok) return
  const r = await run('delete', () => rpc<DeletePolicyResponse>('Policies', 'DeletePolicy', { name: props.name }), `Deleted ${props.name}`)
  if (r.ok) {
    await refresh()
    void router.push({ name: 'policies' })
  }
}
const canDelete = computed(() => !builtin.value && !isDefault.value && !(info.value?.sandboxes?.length))
</script>

<template>
  <section class="view" aria-labelledby="pd-title">
    <RouterLink to="/policies" class="back"><Icon name="back" :size="14" /> Policies</RouterLink>

    <EmptyState v-if="missing" icon="policies" title="No such policy" :text="`There is no policy named “${name}”.`">
      <RouterLink to="/policies" class="btn">Back to policies</RouterLink>
    </EmptyState>

    <template v-else>
      <header class="head">
        <div class="title">
          <h1 id="pd-title">{{ name }}</h1>
          <span v-if="builtin" class="pill"><Icon name="lock" :size="11" /> built-in</span>
          <span v-else class="pill">custom{{ policy?.from ? ` · from ${policy.from}` : '' }}</span>
          <span v-if="isDefault" class="pill pill-solid">default</span>
        </div>
        <div class="actions">
          <button v-if="!isDefault" type="button" class="btn" :disabled="isBusy('default')" @click="makeDefault">Make default</button>
          <button v-if="!builtin" type="button" class="btn btn-danger" :disabled="!canDelete || isBusy('delete')" :title="canDelete ? '' : 'Only an unused custom policy that is not the default can be deleted'" @click="remove">
            <Icon name="trash" :size="14" /> Delete
          </button>
        </div>
      </header>
      <p class="muted used">
        Used by:
        <template v-if="info?.sandboxes?.length">
          <template v-for="(s, i) in info.sandboxes" :key="s">
            <RouterLink :to="`/sandboxes/${encodeURIComponent(s)}`">{{ s }}</RouterLink><span v-if="i < info.sandboxes.length - 1">, </span>
          </template>
        </template>
        <template v-else>no sandbox is given it{{ isDefault ? ' (but it is the default)' : '' }}.</template>
      </p>
      <p v-if="error" class="danger-text" role="alert">{{ error }}</p>

      <form v-if="!builtin" class="add card" novalidate @submit.prevent="addRules">
        <div class="field">
          <span class="label" id="add-decision">Decision</span>
          <div class="segmented" role="radiogroup" aria-labelledby="add-decision">
            <button type="button" role="radio" :aria-checked="add.decision === 'DECISION_ALLOW'" @click="add.decision = 'DECISION_ALLOW'">Allow</button>
            <button type="button" role="radio" :aria-checked="add.decision === 'DECISION_DENY'" @click="add.decision = 'DECISION_DENY'">Deny</button>
          </div>
        </div>
        <div class="field grow">
          <label for="add-res">Resources</label>
          <input id="add-res" v-model="add.resources" class="input mono" placeholder="api.example.com, **.example.org:443, 10.0.0.0/8" autocomplete="off" spellcheck="false" :aria-invalid="!!addError" />
          <span v-if="addError" class="error">{{ addError }}</span>
          <span v-else class="hint">Comma-separated. Deny beats allow. Private networks and cloud metadata are always blocked.</span>
        </div>
        <button type="submit" class="btn btn-accent" :disabled="!add.resources.trim() || isBusy('add')"><Icon name="plus" :size="14" /> Add rules</button>
      </form>
      <p v-else class="note">
        <Icon name="lock" :size="14" /> Built-in policies are read-only and change only when sbx does. Copy it into a custom policy to edit its rules.
      </p>

      <div class="toolbar">
        <FilterInput v-model="filter" placeholder="Filter rules" label="Filter rules" />
        <span class="muted count num">{{ rules.length }} of {{ policy?.rules?.length ?? 0 }} rules</span>
      </div>

      <DataTable :columns="COLUMNS" :rows="rules" :row-key="(r: PolicyRule) => r.id ?? ''" :loading="!policy && !error" :label="`Rules of ${name}`">
        <template #cell-id="{ row }"><span class="mono">{{ row.id }}</span></template>
        <template #cell-decision="{ row }">
          <span class="decision" :class="{ deny: row.decision === 'DECISION_DENY' }">{{ row.decision === 'DECISION_DENY' ? 'deny' : 'allow' }}</span>
        </template>
        <template #cell-resource="{ row }"><span class="mono text">{{ row.resource }}</span></template>
        <template #cell-origin="{ row }">{{ row.origin || '—' }}</template>
        <template #cell-scope="{ row }">{{ scope(row) }}</template>
        <template #cell-actions="{ row }">
          <button v-if="!builtin" type="button" class="icon-btn" :disabled="isBusy(`rm:${row.id}`)" :aria-label="`Remove rule ${row.id}`" title="Remove rule" @click="removeRule(row)">
            <Icon name="trash" :size="14" />
          </button>
        </template>
        <template #empty>
          <EmptyState icon="policies" :title="policy?.rules?.length ? 'No rules match' : 'No rules'" :text="policy?.rules?.length ? 'Try another filter.' : 'With no rules, nothing is allowed out.'" />
        </template>
      </DataTable>
    </template>
  </section>
</template>

<style scoped>
.view {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
  gap: var(--sp-4);
}
.back {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  align-self: flex-start;
  color: var(--muted);
  font-size: var(--fs-sm);
  text-decoration: none;
}
.back:hover {
  color: var(--text);
}
.head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-4);
  flex-wrap: wrap;
}
.title,
.actions {
  display: flex;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
}
.used {
  font-size: var(--fs-sm);
}
.add {
  display: flex;
  align-items: flex-start;
  gap: var(--sp-4);
  padding: var(--sp-4);
  flex-wrap: wrap;
}
.add > .btn {
  margin-top: 25px;
}
.grow {
  flex: 1 1 320px;
}
.note {
  display: flex;
  align-items: center;
  gap: 8px;
  color: var(--text-2);
  font-size: var(--fs-sm);
}
.toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--sp-3);
}
.count {
  font-size: var(--fs-xs);
}
.text {
  color: var(--text);
}
.decision {
  font-size: var(--fs-xs);
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--text-2);
}
.decision.deny {
  color: var(--red);
}
</style>
