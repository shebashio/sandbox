<script setup lang="ts">
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { getUsage, listTenants, resumeTenant, setQuota, suspendTenant } from '../api/admin'
import { errorMessage } from '../api/client'
import { num, unixSeconds } from '../api/proto'
import type { Tenant, TenantUsageRow, UsageResponse } from '../api/types'
import DataTable from '../components/DataTable.vue'
import Dialog from '../components/Dialog.vue'
import EmptyState from '../components/EmptyState.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import RelTime from '../components/RelTime.vue'
import type { Column } from '../components/types'
import { useAction } from '../composables/useAction'
import { confirm } from '../composables/useConfirm'
import { useMe } from '../composables/useMe'
import { day, mib } from '../lib/format'
import {
  QUOTA_FIELDS,
  memoryInUse,
  quotaForm,
  quotaSummary,
  usageFigures,
  validateQuota,
  type QuotaField,
} from '../lib/tenants'

/** The meter's cadence: `now` cannot change faster than this. */
const REFRESH_MS = 15_000
const DAY_CHOICES = [7, 30, 90] as const

const { admin, hosted, ready } = useMe()
const isAdmin = computed(() => admin.value && hosted.value)
const { run, isBusy } = useAction()

// ---- Tenants ----------------------------------------------------------------

const tenants = ref<Tenant[]>([])
const loaded = ref(false)
const error = ref<string | null>(null)
const updatedAt = ref<Date | null>(null)
// A list that left before a change came back is stale: drop it.
let latest = 0
let changes = 0

async function loadTenants() {
  const seq = ++latest
  const at = changes
  try {
    const r = await listTenants()
    if (seq !== latest || at !== changes) return
    tenants.value = r.tenants ?? []
    error.value = null
    updatedAt.value = new Date()
  } catch (e) {
    if (seq === latest) error.value = errorMessage(e)
  } finally {
    if (seq === latest) loaded.value = true
  }
}

function replaceTenant(id: string, t: Tenant) {
  changes++
  tenants.value = tenants.value.map((x) => (x.id === id ? { ...t, id: t.id ?? id } : x))
}

const COLUMNS: Column[] = [
  { key: 'id', label: 'Tenant', width: '90px' },
  { key: 'email', label: 'Email' },
  { key: 'state', label: 'State', width: '110px' },
  { key: 'now', label: 'Now' },
  { key: 'quota', label: 'Quota', wide: true },
  { key: 'usage', label: 'Last 30 days', wide: true },
  { key: 'actions', label: 'Actions', srOnly: true, width: '190px', align: 'right' },
]

const isSuspended = (t: Tenant) => t.state === 'suspended'

async function suspend(t: Tenant) {
  const id = t.id ?? ''
  const running = num(t.now?.running)
  const ok = await confirm({
    title: `Suspend ${id}?`,
    message:
      'Every call from this tenant is refused from now on, and its running sandboxes are stopped and saved. Nothing is deleted: resume the tenant to let it back in.',
    detail: [`${id} · ${t.email ?? ''}`, running ? `${running} running sandbox${running === 1 ? '' : 'es'} will stop` : '']
      .filter(Boolean)
      .join('\n'),
    confirmLabel: 'Suspend tenant',
    danger: true,
  })
  if (!ok) return
  const r = await run(`state:${id}`, () => suspendTenant(id), `Suspended ${id}`)
  if (r.ok) replaceTenant(id, r.value)
  await loadTenants()
}

async function resume(t: Tenant) {
  const id = t.id ?? ''
  const r = await run(`state:${id}`, () => resumeTenant(id), `Resumed ${id}`)
  if (r.ok) replaceTenant(id, r.value)
  await loadTenants()
}

// ---- Quota dialog -------------------------------------------------------------

const editing = ref<Tenant | null>(null)
const tried = ref(false)
const form = reactive(quotaForm(undefined))
const checked = computed(() => validateQuota(form))
const errors = computed<Partial<Record<QuotaField, string>>>(() => (checked.value.ok ? {} : checked.value.errors))

const FIELD_LABELS: Record<QuotaField, string> = {
  maxSandboxes: 'Sandboxes',
  maxRunning: 'Running at once',
  maxCpus: 'vCPUs',
  maxMemoryMib: 'Memory (MiB)',
}
function hint(f: QuotaField): string {
  if (f === 'maxMemoryMib') {
    const n = num(String(form.maxMemoryMib))
    return n > 0 ? `${mib(n)}. 0 is no limit.` : '0 is no limit.'
  }
  return '0 is no limit.'
}

function openQuota(t: Tenant) {
  Object.assign(form, quotaForm(t.quota))
  tried.value = false
  editing.value = t
}

async function saveQuota() {
  tried.value = true
  const id = editing.value?.id
  const v = checked.value
  if (!id || !v.ok) return
  const r = await run(`quota:${id}`, () => setQuota(id, v.value), `Saved the quota of ${id}`)
  if (!r.ok) return
  replaceTenant(id, r.value)
  editing.value = null
  await loadTenants()
}

// ---- Usage -----------------------------------------------------------------------

const days = ref<number>(30)
const usage = ref<UsageResponse | null>(null)
const usageError = ref<string | null>(null)
const usageLoading = ref(false)
let usageSeq = 0

async function loadUsage() {
  const seq = ++usageSeq
  usageLoading.value = true
  try {
    const r = await getUsage(days.value)
    if (seq !== usageSeq) return
    usage.value = r
    usageError.value = null
  } catch (e) {
    if (seq === usageSeq) usageError.value = errorMessage(e)
  } finally {
    if (seq === usageSeq) usageLoading.value = false
  }
}
watch(days, () => void loadUsage())

const usageRows = computed(() =>
  [...(usage.value?.usage ?? [])].sort(
    (a, b) => num(b.cpuSeconds) - num(a.cpuSeconds) || (a.tenant ?? '').localeCompare(b.tenant ?? ''),
  ),
)
const usageRange = computed(() => {
  const from = unixSeconds(usage.value?.from)
  const to = unixSeconds(usage.value?.to)
  return from && to ? `${day(from)} – ${day(to)}` : ''
})
const USAGE_COLUMNS: Column[] = [
  { key: 'tenant', label: 'Tenant', width: '90px' },
  { key: 'email', label: 'Email' },
  { key: 'hours', label: 'Hours running', align: 'right', width: '140px' },
  { key: 'cpuHours', label: 'vCPU-hours', align: 'right', width: '120px' },
  { key: 'gibHours', label: 'GiB-hours', align: 'right', width: '120px' },
]

// ---- Refresh ---------------------------------------------------------------------

let timer: ReturnType<typeof setInterval> | null = null
function refresh() {
  void loadTenants()
  void loadUsage()
}
watch(
  isAdmin,
  (yes) => {
    if (!yes || timer) return
    refresh()
    timer = setInterval(() => {
      if (document.visibilityState !== 'hidden') void loadTenants()
    }, REFRESH_MS)
  },
  { immediate: true },
)
onBeforeUnmount(() => {
  if (timer) clearInterval(timer)
  timer = null
})
</script>

<template>
  <section class="view" aria-labelledby="admin-title">
    <PageHeader heading-id="admin-title" title="Admin" subtitle="Every tenant of this host: its limits, what it runs now and what it has used.">
      <template v-if="isAdmin">
        <span v-if="updatedAt" class="updated muted">Updated <RelTime :at="updatedAt" /></span>
        <button type="button" class="btn" @click="refresh"><Icon name="refresh" :size="14" /> Refresh</button>
      </template>
    </PageHeader>

    <EmptyState
      v-if="ready && !isAdmin"
      icon="lock"
      title="Administrators only"
      text="This page is for the administrators of a hosted sbx-api, as listed in its configuration."
    />

    <template v-else>
      <p v-if="error" class="danger-text" role="alert">{{ error }}</p>

      <DataTable
        :columns="COLUMNS"
        :rows="tenants"
        :row-key="(t: Tenant) => t.id ?? t.email ?? ''"
        :loading="!loaded"
        :fill="false"
        :skeleton-rows="3"
        label="Tenants"
      >
        <template #cell-id="{ row }"><span class="mono strong">{{ row.id }}</span></template>
        <template #cell-email="{ row }"><span class="text ellipsis email" :title="row.email">{{ row.email || '—' }}</span></template>
        <template #cell-state="{ row }">
          <span v-if="isSuspended(row)" class="pill pill-danger"><Icon name="lock" :size="11" /> suspended</span>
          <span v-else-if="row.state === 'active'" class="pill">active</span>
          <span v-else class="pill">{{ row.state || 'unknown' }}</span>
        </template>
        <template #cell-now="{ row }">
          <template v-if="row.now">
            <span class="line num">{{ num(row.now.sandboxes) }} sandboxes · {{ num(row.now.running) }} running</span>
            <span class="sub num">
              {{ num(row.now.cpus) }} vCPUs · {{ memoryInUse(row.now.memoryMib) }} · seen
              <RelTime :at="unixSeconds(row.now.seenUnix)" />
            </span>
          </template>
          <span v-else class="muted">—</span>
        </template>
        <template #cell-quota="{ row }">
          <span v-for="(l, i) in quotaSummary(row.quota)" :key="i" :class="i ? 'sub' : 'line'">{{ l }}</span>
        </template>
        <template #cell-usage="{ row }">
          <span class="line num">{{ usageFigures(row.usage30d).hours }} h running</span>
          <span class="sub num">{{ usageFigures(row.usage30d).cpuHours }} vCPU-h · {{ usageFigures(row.usage30d).gibHours }} GiB-h</span>
        </template>
        <template #cell-actions="{ row }">
          <div class="actions">
            <button type="button" class="btn btn-sm btn-ghost" :aria-label="`Edit the quota of ${row.id}`" @click="openQuota(row)">Edit quota</button>
            <button
              v-if="isSuspended(row)"
              type="button"
              class="btn btn-sm"
              :disabled="isBusy(`state:${row.id}`)"
              :aria-label="`Resume ${row.id}`"
              @click="resume(row)"
            >
              Resume
            </button>
            <button
              v-else
              type="button"
              class="btn btn-sm btn-danger"
              :disabled="isBusy(`state:${row.id}`)"
              :aria-label="`Suspend ${row.id}`"
              @click="suspend(row)"
            >
              Suspend
            </button>
          </div>
        </template>
        <template #empty>
          <EmptyState icon="tenants" title="No tenants yet" text="Add one on the host with sbx-api tenant." />
        </template>
      </DataTable>

      <p class="note muted">
        <Icon name="info" :size="14" />
        <span>Tenants are added and removed on the host with <code>sbx-api tenant</code>, which makes each one's Linux user and service.</span>
      </p>

      <section class="card usage" aria-labelledby="usage-title">
        <header class="usage-head">
          <div>
            <h2 id="usage-title" class="section-title">Usage</h2>
            <p class="muted range">
              Metered use per tenant{{ usageRange ? `, ${usageRange}` : '' }}. A running sandbox accrues its vCPUs and memory every second.
            </p>
          </div>
          <div class="segmented" role="radiogroup" aria-label="Days of usage">
            <button
              v-for="d in DAY_CHOICES"
              :key="d"
              type="button"
              role="radio"
              :aria-checked="days === d"
              @click="days = d"
            >
              {{ d }} days
            </button>
          </div>
        </header>
        <p v-if="usageError" class="danger-text" role="alert">{{ usageError }}</p>
        <DataTable
          :columns="USAGE_COLUMNS"
          :rows="usageRows"
          :row-key="(u: TenantUsageRow) => u.tenant ?? u.email ?? ''"
          :loading="usageLoading && !usage"
          :fill="false"
          :skeleton-rows="3"
          label="Usage per tenant"
        >
          <template #cell-tenant="{ row }"><span class="mono strong">{{ row.tenant }}</span></template>
          <template #cell-email="{ row }"><span class="text ellipsis email" :title="row.email">{{ row.email || '—' }}</span></template>
          <template #cell-hours="{ row }">{{ usageFigures(row).hours }}</template>
          <template #cell-cpuHours="{ row }">{{ usageFigures(row).cpuHours }}</template>
          <template #cell-gibHours="{ row }">{{ usageFigures(row).gibHours }}</template>
          <template #empty>
            <EmptyState icon="activity" title="No usage" :text="`Nothing ran in the last ${days} days.`" />
          </template>
        </DataTable>
      </section>
    </template>

    <Dialog
      :open="editing !== null"
      :title="`Quota of ${editing?.id ?? ''}`"
      :description="`${editing?.email ?? ''}. Checked when a sandbox is created or started; 0 is no limit.`"
      :width="520"
      @close="editing = null"
    >
      <form id="quota-form" class="form-grid" novalidate @submit.prevent="saveQuota">
        <div v-for="f in QUOTA_FIELDS" :key="f" class="field">
          <label :for="`quota-${f}`">{{ FIELD_LABELS[f] }}</label>
          <input
            :id="`quota-${f}`"
            v-model="form[f]"
            type="number"
            min="0"
            step="1"
            inputmode="numeric"
            class="input num"
            :aria-invalid="tried && !!errors[f]"
          />
          <span v-if="tried && errors[f]" class="error">{{ errors[f] }}</span>
          <span v-else class="hint">{{ hint(f) }}</span>
        </div>
      </form>
      <template #footer>
        <button type="button" class="btn" @click="editing = null">Cancel</button>
        <button type="submit" form="quota-form" class="btn btn-primary" :disabled="isBusy(`quota:${editing?.id}`)">Save quota</button>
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
.updated {
  font-size: var(--fs-xs);
}
.danger-text {
  margin-bottom: var(--sp-3);
}
.strong {
  color: var(--text);
  font-weight: 600;
}
.text {
  color: var(--text);
}
.email {
  display: inline-block;
  max-width: 240px;
  vertical-align: middle;
}
.line {
  display: block;
  color: var(--text);
  white-space: nowrap;
}
.sub {
  display: block;
  color: var(--muted);
  font-size: var(--fs-xs);
  white-space: nowrap;
}
.actions {
  display: flex;
  justify-content: flex-end;
  align-items: center;
  gap: 6px;
}
.note {
  display: flex;
  align-items: center;
  gap: 8px;
  margin: var(--sp-3) 0 var(--sp-6);
  font-size: var(--fs-sm);
}
.note svg {
  flex: none;
}
.usage {
  padding: var(--sp-5);
}
.usage-head {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  gap: var(--sp-4);
  flex-wrap: wrap;
  margin-bottom: var(--sp-4);
}
.range {
  margin-top: 4px;
  font-size: var(--fs-sm);
}
</style>
