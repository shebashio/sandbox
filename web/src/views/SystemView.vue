<script setup lang="ts">
import { hostCommand } from '../lib/fleet'
import { remote } from '../api/target'
import { computed, ref } from 'vue'
import { errorMessage, rpc } from '../api/client'
import type { InfoResponse } from '../api/types'
import FieldList from '../components/FieldList.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import type { FieldRow } from '../components/types'
import { useMe } from '../composables/useMe'

const { me, mode } = useMe()
const info = ref<InfoResponse | null>(null)
const error = ref<string | null>(null)
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    info.value = await rpc<InfoResponse>('System', 'Info', {})
    error.value = null
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loading.value = false
  }
}
void load()

const checks = computed(() => info.value?.checks ?? [])
const failing = computed(() => checks.value.filter((c) => !c.ok).length)
const facts = computed<FieldRow[]>(() => [
  { label: 'sbxd version', value: info.value?.version ?? '' },
  { label: 'Driver', value: info.value?.driver ?? '' },
  { label: 'Web server', value: me.value?.version ?? '' },
  { label: 'Mode', value: remote ? 'remote · ' + remote.name : mode.value === 'hosted' ? 'hosted (sbx-api)' : 'local (sbx web)' },
  ...(me.value?.email ? [{ label: 'Signed in as', value: me.value.email }] : []),
  ...(me.value?.tenant ? [{ label: 'Tenant', value: me.value.tenant, mono: true }] : []),
])
</script>

<template>
  <section class="view" aria-labelledby="sys-title">
    <PageHeader heading-id="sys-title" title="System" :subtitle="`The sandbox daemon and the host checks behind ${hostCommand('doctor')}.`">
      <button type="button" class="btn" :disabled="loading" @click="load"><Icon name="refresh" :size="14" /> Re-run checks</button>
    </PageHeader>
    <p v-if="error" class="danger-text" role="alert">{{ error }}</p>

    <div class="grid">
      <section class="card card-pad" aria-labelledby="sys-about">
        <h2 id="sys-about" class="section-title">About</h2>
        <FieldList :rows="facts" />
      </section>

      <section class="card card-pad" aria-labelledby="sys-doctor">
        <div class="doc-head">
          <h2 id="sys-doctor" class="section-title">Doctor</h2>
          <span v-if="info && checks.length" class="summary" :class="{ bad: failing }">
            <span class="dot" aria-hidden="true" />
            {{ failing ? `${failing} of ${checks.length} checks failing` : `All ${checks.length} checks pass` }}
          </span>
        </div>
        <div v-if="!info && !error" class="loading" aria-busy="true">
          <span v-for="i in 5" :key="i" class="skeleton" :style="{ width: `${40 + i * 8}%` }" />
        </div>
        <ul v-else class="checks">
          <li v-for="c in checks" :key="c.name" :class="{ fail: !c.ok }">
            <span class="icon" :aria-label="c.ok ? 'ok' : 'failing'"><Icon :name="c.ok ? 'check' : 'x'" :size="14" :stroke-width="2.25" /></span>
            <div>
              <p class="cname">{{ c.name }}</p>
              <p v-if="c.detail" class="detail">{{ c.detail }}</p>
            </div>
          </li>
          <li v-if="info && !checks.length" class="muted">No checks reported.</li>
        </ul>
      </section>
    </div>
  </section>
</template>

<style scoped>
.grid {
  display: grid;
  grid-template-columns: minmax(260px, 1fr) minmax(0, 2fr);
  gap: var(--sp-4);
  align-items: start;
}
.card h2 {
  margin-bottom: var(--sp-4);
}
.doc-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  gap: var(--sp-3);
}
.summary {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-size: var(--fs-sm);
  font-weight: 600;
}
.summary .dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: var(--green);
}
.summary.bad {
  color: var(--red);
}
.summary.bad .dot {
  background: var(--red);
}
.checks {
  list-style: none;
  margin: 0;
  padding: 0;
}
.checks li {
  display: flex;
  gap: 12px;
  padding: 12px 0;
  border-top: 1px solid var(--rule);
}
.checks li:first-child {
  border-top: 0;
  padding-top: 0;
}
.icon {
  display: grid;
  place-items: center;
  flex: none;
  width: 22px;
  height: 22px;
  border: 1px solid var(--rule-strong);
  border-radius: 50%;
  color: var(--text);
}
.fail .icon {
  border-color: rgba(255, 95, 86, 0.6);
  color: var(--red);
}
.cname {
  font-weight: 600;
  color: var(--text);
}
.detail {
  margin-top: 2px;
  color: var(--text-2);
  font-size: var(--fs-sm);
  white-space: pre-wrap;
  word-break: break-word;
}
.fail .detail {
  font-family: var(--font-mono);
  font-size: var(--fs-xs);
}
.loading {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
@media (max-width: 900px) {
  .grid {
    grid-template-columns: 1fr;
  }
}
</style>
