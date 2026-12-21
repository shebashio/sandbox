<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { errorMessage, request } from '../api/client'
import PageHeader from '../components/PageHeader.vue'

interface Page {
  entries: { seq: number; ts: string; kind: string; level: string; sandbox: string | null }[]
  next_before: number | null
  verified_records: number
  from_genesis: boolean
}

const filters = ref({ q: '', sandbox: '', kind: '', level: '', since: '', until: '' })
let applied = { ...filters.value }
const page = ref<Page>()
const loading = ref(false)
const error = ref('')

async function search(before?: number) {
  if (loading.value) return
  if (before === undefined) applied = { ...filters.value }
  loading.value = true
  error.value = ''
  page.value = undefined
  try {
    page.value = await request<Page>('POST', '/api/v1/audit/search', { ...applied, before })
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loading.value = false
  }
}

onMounted(() => search())
</script>

<template>
  <section aria-labelledby="audit-title">
    <PageHeader heading-id="audit-title" title="Audit" subtitle="Local events, newest first. Search checks the retained chain and shows only event metadata." />
    <form @submit.prevent="search()">
      <label>Search<input v-model.trim="filters.q" class="input" type="search" maxlength="128" placeholder="Event, ID, time or sequence" /></label>
      <label>Sandbox ID prefix<input v-model.trim="filters.sandbox" class="input" maxlength="64" /></label>
      <label>Exact event<input v-model.trim="filters.kind" class="input" maxlength="128" placeholder="sandbox.exec" /></label>
      <label>Level<select v-model="filters.level" class="input">
        <option value="">All levels</option>
        <option>INFO</option><option>WARN</option><option>ERROR</option>
      </select></label>
      <label>Since (UTC)<input v-model.trim="filters.since" class="input" maxlength="32" placeholder="2026-01-01T00:00:00Z" /></label>
      <label>Until (UTC)<input v-model.trim="filters.until" class="input" maxlength="32" placeholder="2026-12-31T23:59:59Z" /></label>
      <button type="submit" class="btn btn-accent" :disabled="loading">Search and verify</button>
    </form>
    <p v-if="loading" role="status">Verifying audit log…</p>
    <p v-else-if="error" role="alert">{{ error }}</p>
    <template v-else-if="page">
      <p role="status">
        Verified {{ page.verified_records }} records. Showing {{ page.entries.length }} matches.
        <strong v-if="!page.from_genesis">Earlier history is missing.</strong>
      </p>
      <p v-if="!page.entries.length">No events match these filters.</p>
      <div v-else class="results card">
        <table>
          <thead><tr><th>Sequence</th><th>Time (UTC)</th><th>Event</th><th>Level</th><th>Sandbox</th></tr></thead>
          <tbody class="mono">
            <tr v-for="entry in page.entries" :key="entry.seq">
              <td>{{ entry.seq }}</td><td>{{ entry.ts }}</td><td>{{ entry.kind }}</td>
              <td>{{ entry.level }}</td><td>{{ entry.sandbox ?? '—' }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <button v-if="page.next_before !== null" type="button" class="btn" @click="search(page.next_before)">Older matches</button>
    </template>
  </section>
</template>

<style scoped>
section { min-width: 0; }
p { margin:16px 0; color:var(--text-2) }
p[role=alert], strong { color:var(--amber) }
th { background:var(--panel-raised); font-size:var(--fs-sm) }
tbody tr:hover { background:var(--hover) }
label { min-width:0; font-size:var(--fs-sm) }
form { display: flex; flex-wrap: wrap; align-items: end; gap: 12px; }
label { display: grid; gap: 4px; flex: 1 1 180px; color: var(--muted); }
.results { overflow-x: auto; margin-bottom: 16px; }
table { width: 100%; border-collapse: collapse; white-space: nowrap; }
th, td { padding: 9px 12px; text-align: left; border-bottom: 1px solid var(--rule); }
th { color: var(--muted); }
</style>
