<script setup lang="ts">
import { scoped, remote } from '../api/target'
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { ApiError, errorMessage, request, rpc, type Service } from '../api/client'
import FilterInput from '../components/FilterInput.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import { useStats } from '../composables/useStats'

interface Method {
  service: Service
  method: string
  mutates: boolean
  schema: { input: string; output: string; fields: [string, string, boolean][] }
}
const { sandboxes } = useStats()
const methods = ref<Method[]>([])
const filter = ref('')
const selected = ref<Method>()
const body = ref('{}')
const response = ref('')
const error = ref('')
const loading = ref(false)
const running = ref(false)
const elapsed = ref(0)
let pending: AbortController | undefined
const path = (m: Method) => m.service + '/' + m.method
const matches = computed(() => methods.value.filter((m) => path(m).toLowerCase().includes(filter.value.trim().toLowerCase())))
const fields = computed(() => selected.value?.schema.fields ?? [])

function reset() {
  const example: Record<string, string> = {}
  if (fields.value.some(([k]) => k === 'sandbox') && sandboxes.value[0]?.name) example.sandbox = sandboxes.value[0].name
  body.value = JSON.stringify(example, null, 2)
  error.value = ''
  response.value = ''
}
watch(selected, reset)
async function load() {
  loading.value = true
  error.value = ''
  try {
    methods.value = (await request<Method[]>('GET', '/api/v1/methods')).filter(m => !remote || m.service !== 'Secrets')
    selected.value = methods.value.find((m) => path(m) === 'Sandboxes/List') ?? methods.value[0]
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    loading.value = false
  }
}
onMounted(load)
onUnmounted(() => pending?.abort())

async function send() {
  const m = selected.value
  if (!m || m.mutates || running.value) return
  error.value = ''
  response.value = ''
  let data: unknown
  try { data = JSON.parse(body.value) } catch {
    error.value = 'Invalid JSON. Check the quotes and commas.'
    return
  }
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    error.value = 'The request must be a JSON object.'
    return
  }
  const started = performance.now()
  pending = new AbortController()
  running.value = true
  try {
    const result = await rpc(m.service, m.method, data, { signal: pending.signal })
    elapsed.value = Math.round(performance.now() - started)
    response.value = JSON.stringify(result, null, 2)
  } catch (e) {
    error.value = pending.signal.aborted ? 'Request cancelled.' :
      e instanceof ApiError ? `${e.status} ${e.code} · ${e.message}` : errorMessage(e)
  } finally {
    running.value = false
  }
}
</script>

<template>
  <section>
    <PageHeader title="API explorer" subtitle="Inspect the request schema and run read-only calls with your current session." />
    <p v-if="loading" role="status">Loading methods…</p>
    <div v-else-if="!methods.length">
      <p role="alert" class="danger-text">{{ error || 'No methods available.' }}</p>
      <button class="btn" @click="load">Retry</button>
    </div>
    <div v-else class="workbench">
      <div class="card catalog">
        <FilterInput v-model="filter" label="Find methods" placeholder="Find methods…" />
        <div class="methods">
          <button v-for="m in matches" :key="path(m)" :disabled="running" :aria-pressed="selected === m" @click="selected = m">
            <span>{{ path(m) }}</span><small :class="{ write:m.mutates }">{{ m.mutates ? 'Write' : 'Read' }}</small>
          </button>
          <p v-if="!matches.length" class="muted">No matching methods.</p>
        </div>
      </div>
      <article v-if="selected" class="card card-pad">
        <div class="endpoint"><strong>POST</strong><code>{{ scoped('/api/v1/rpc/') }}{{ path(selected) }}</code></div>
        <p class="muted">{{ selected.schema.input }} → {{ selected.schema.output }}</p>
        <dl v-if="fields.length">
          <template v-for="[name, type, repeated] in fields" :key="name">
            <dt><code>{{ name }}</code></dt><dd>{{ type }}{{ repeated ? '[]' : '' }}</dd>
          </template>
        </dl>
        <p v-else class="muted">No request fields.</p>
        <p v-if="selected.mutates" class="notice"><Icon name="lock" /> This method changes data. Use the dedicated controls or CLI command to run it.</p>
        <template v-else>
          <div class="row">
            <label for="rpc-body">Request JSON</label>
            <button class="btn btn-sm" :disabled="running" @click="reset">Reset</button>
          </div>
          <textarea id="rpc-body" v-model="body" spellcheck="false" :disabled="running"
            @keydown.meta.enter.prevent="send" @keydown.ctrl.enter.prevent="send" />
          <div class="row">
            <span class="muted">Session credentials are included automatically.</span>
            <button v-if="running" class="btn" @click="pending?.abort()">Cancel</button>
            <button v-else class="btn btn-primary" @click="send"><Icon name="play" /> Send request</button>
          </div>
          <p v-if="error" class="danger-text" role="alert">{{ error }}</p>
          <div v-if="response">
            <div class="row"><h2>Response</h2><span role="status">200 OK · {{ elapsed }} ms</span></div>
            <pre tabindex="0">{{ response }}</pre>
          </div>
        </template>
      </article>
    </div>
  </section>
</template>

<style scoped>
.workbench { display:grid; grid-template-columns: minmax(255px, 28%) minmax(0,1fr); gap:18px; align-items:start }
.catalog { display:grid; gap:12px; padding:14px; min-width:0 }
.catalog .filter { width:100% }
.methods { overflow:auto; max-height:calc(100dvh - 295px); min-height:120px }
.methods button {
  display:flex; gap:5px; justify-content:space-between; padding:10px 8px; width:100%; align-items:center;
  color:var(--text-2); font:inherit; font-size:13px; cursor:pointer; text-align:left;
  border:none; border-radius:6px; background:none; overflow-wrap:anywhere;
}
.methods button:hover { background:var(--hover) }
.methods button[aria-pressed=true] { background:#203326; color:var(--green) }
small, strong, [role=status] { color:var(--green) }
.write { color:var(--amber) }
article { display:grid; gap:15px; min-width:0; overflow-wrap:anywhere }
.row, .endpoint, .notice { display:flex; align-items:center; gap:10px; flex-wrap:wrap }
.row { justify-content:space-between }
.row span, .notice { font-size:var(--fs-sm) }
.notice { padding:14px; background:var(--panel-raised); border-radius:8px }
dl { display:grid; grid-template-columns:auto 1fr; gap:8px 18px; border-block:1px solid var(--rule); margin:0; padding:14px 0 }
dd { margin:0; color:var(--muted); font-size:13px }
pre, textarea { color:var(--text); background:var(--bg); border:1px solid var(--rule); border-radius:9px; padding:14px; font:13px/1.55 var(--font-mono); white-space:pre-wrap; max-height:45dvh; overflow:auto }
textarea { width:100%; min-height:120px; resize:vertical }
@media(max-width:820px) {
  .workbench { grid-template-columns:minmax(0,1fr) }
  .methods { max-height:20dvh }
  article { padding:16px }
}
</style>
