<script setup lang="ts">
import { computed, ref } from 'vue'
import { errorMessage } from '../api/client'
import { forgetHost, loadHosts, probeHost, registerHost, registry, type Host, type ProbeResult } from '../api/hosts'
import { fleetBase, validName } from '../api/target'
import AddHostDialog from '../components/AddHostDialog.vue'
import Icon from '../components/Icon.vue'
import PageHeader from '../components/PageHeader.vue'
import { confirm } from '../composables/useConfirm'

const adding = ref(false)
const name = ref('')
const profile = ref('')
const busy = ref('')
const error = ref('')
type ProbeState =
  | { phase: 'pending' }
  | { phase: 'failed'; message: string }
  | { phase: 'success'; result: ProbeResult }

const probes = ref(new Map<string, ProbeState>())
const rows = computed(() => registry.value?.hosts.map(host => {
  const key = fleetBase(host)
  return { host, key, state: probes.value.get(key) }
}))

async function run(action: string, task: () => Promise<void>) {
  if (busy.value) return
  busy.value = action
  error.value = ''
  try { await task() }
  catch (e) { error.value = errorMessage(e) }
  finally { busy.value = '' }
}

function refresh() {
  return run('refresh', async () => {
    const data = await loadHosts()
    if (!data.profiles.includes(profile.value)) profile.value = data.profiles[0] ?? ''
    const active = new Set(data.hosts.map(fleetBase))
    for (const key of probes.value.keys()) {
      if (!active.has(key)) probes.value.delete(key)
    }
  })
}
void refresh()

function register() {
  return run('register', async () => {
    await registerHost(name.value.trim(), profile.value)
    name.value = ''
  })
}

function openConnectedHost(host: Host) {
  adding.value = false
  window.location.assign(fleetBase(host))
}

async function probe(host: Host) {
  const key = fleetBase(host)
  if (busy.value || probes.value.get(key)?.phase === 'pending') return
  probes.value.set(key, { phase: 'pending' })
  try {
    const result = await probeHost(host)
    if (probes.value.has(key)) probes.value.set(key, { phase: 'success', result })
  } catch (e) {
    if (probes.value.has(key)) probes.value.set(key, { phase: 'failed', message: errorMessage(e) })
  }
}

async function forget(host: Host) {
  if (await confirm({
    title: 'Forget ' + host.name + '?',
    message: 'This removes the registration from this controller. Remote sandboxes keep running. Existing bookmarks for this registration will stop working.',
    confirmLabel: 'Forget host', danger: true,
  })) await run('forget', async () => {
    await forgetHost(host)
    probes.value.delete(fleetBase(host))
  })
}
</script>

<template>
  <section>
    <PageHeader title="Hosts" subtitle="Switch workspaces in this tab. Other tabs stay on their current host.">
      <button class="btn" :disabled="!!busy" @click="refresh">{{ busy === 'refresh' ? 'Refreshing…' : 'Refresh' }}</button>
      <button class="btn btn-primary" :disabled="!!busy || !registry" @click="adding = true">
        <Icon name="plus" /> Add host
      </button>
    </PageHeader>
    <AddHostDialog v-if="adding" @close="adding = false" @connected="openConnectedHost" />
    <p v-if="error" role="alert" class="danger-text">{{ error }}</p>
    <template v-if="registry">
      <h2>Registered hosts <span class="muted">{{ registry.hosts.length }}</span></h2>
      <p v-if="!registry.hosts.length" class="muted">No remote hosts yet. Add a host over SSH to open its workspace in this tab.</p>
      <ul v-else>
        <li v-for="{ host, key, state } in rows" :key="key">
          <div class="identity">
            <strong class="mono">{{ host.name }}</strong>
            <p v-if="registry.profiles.includes(host.profile)" class="muted">Profile · {{ host.profile }}</p>
            <p v-else class="muted">SSH · Host key pinned</p>
          </div>
          <div class="probe" role="status" aria-atomic="true">
            <template v-if="state?.phase === 'success'">
              <strong class="ok">Reachable</strong>
              <p class="muted">Version {{ state.result.version }} · Driver {{ state.result.driver || 'unknown' }}</p>
            </template>
            <template v-else-if="state?.phase === 'failed'">
              <strong class="danger-text">Probe failed</strong>
              <p class="muted">{{ state.message }}</p>
            </template>
            <span v-else class="muted">{{ state ? 'Probing…' : 'Not probed' }}</span>
          </div>
          <div class="actions">
            <button class="btn" :disabled="!!busy || state?.phase === 'pending'" @click="probe(host)">
              {{ state?.phase === 'failed' ? 'Retry probe' : 'Probe' }}
            </button>
            <button class="btn danger-text" :disabled="!!busy || state?.phase === 'pending'" @click="forget(host)">Forget</button>
            <a class="btn" :href="key">Open host →</a>
          </div>
        </li>
      </ul>
      <details class="panel">
        <summary>Register an approved SSH profile</summary>
        <p class="muted">Connection settings come from profiles approved on this controller.</p>
        <form v-if="registry.profiles.length" @submit.prevent="register">
          <label>Host name
            <input v-model.trim="name" class="input mono" required autocomplete="off" placeholder="build-west"
              maxlength="32" aria-describedby="name-help" :disabled="!!busy" />
          </label>
          <label>Approved profile
            <select v-model="profile" class="select" required :disabled="!!busy">
              <option v-for="p in registry.profiles" :key="p" :value="p">{{ p }}</option>
            </select>
          </label>
          <button class="btn" :disabled="!!busy || !validName(name) || !profile">Register host</button>
        </form>
        <p v-if="registry.profiles.length" id="name-help" class="muted">Start with a lowercase letter. Use up to 32 lowercase letters, digits or hyphens. “local” is reserved.</p>
        <p v-else>Approve a profile locally, then refresh this list.</p>
        <details>
          <summary>How to approve an SSH profile</summary>
          <p>Verify the SSH host key on your controller first. Replace the alias and socket below with the remote daemon’s settings.</p>
          <code>sbx host approve dev my-ssh-alias --socket /home/user/.local/share/sbx/sbxd.sock</code>
          <p>Run this in the controller terminal using the same sbx home as the portal. Refresh, register a name, then select Probe.</p>
        </details>
      </details>
    </template>
  </section>
</template>

<style scoped>
.panel { background:var(--panel); border:1px solid var(--rule); border-radius:var(--radius-lg); padding:var(--sp-4); margin-top:var(--sp-5) }
summary { cursor:pointer; font-weight:600 }
details[open] > summary { margin-bottom:8px }
details details { margin-top:16px; font-size:var(--fs-sm) }
code { display:block; margin:8px 0; overflow-wrap:anywhere }
h2 { font-size:var(--fs-lg); margin-bottom:6px }
p, span { font-size:var(--fs-sm); overflow-wrap:anywhere }
[role=alert] { margin-bottom:16px }
form, li, .actions { display:flex; flex-wrap:wrap; align-items:center; gap:16px }
form { margin-top:20px; align-items:flex-end }
#name-help { margin-top:10px }
label { display:grid; gap:7px; flex:1 1 200px; min-width:0 }
ul { margin-top:16px; padding:0; border-top:1px solid var(--rule) }
li { padding:18px 0; border-bottom:1px solid var(--rule) }
.probe { flex:2 1 220px; min-width:0; font-size:var(--fs-sm) }
.identity { flex:1 1 180px; overflow-wrap:anywhere }
.actions { gap:8px }
.ok { color:var(--green) }
</style>
