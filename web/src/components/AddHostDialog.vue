<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref } from 'vue'
import { errorMessage } from '../api/client'
import {
  connectHost, inspectHost, loadIdentities, lookupAlias, registry, scanHost, validSshName,
  type Host, type HostInspection, type HostKey, type HostLogin,
} from '../api/hosts'
import { validName } from '../api/target'
import Dialog from './Dialog.vue'
import Icon from './Icon.vue'

const emit = defineEmits<{ close: []; connected: [host: Host] }>()
const name = ref('')
const address = ref('')
const user = ref('')
const port = ref(22)
const identity = ref('')
const identities = ref<string[]>([])
const loadingKeys = ref(false)
const keyError = ref('')
const scanned = ref<HostKey>()
const expected = ref('')
const inspection = ref<HostInspection>()
const consent = ref(false)
const busy = ref(false)
const importing = ref(false)
const imported = ref('')
const error = ref('')
const heading = ref<HTMLElement>()
const controller = new AbortController()

// A fresh dialog owns each attempt. Closing it cancels read-only requests.
onBeforeUnmount(() => controller.abort())
async function readKeys() {
  loadingKeys.value = true
  keyError.value = ''
  try {
    identities.value = await loadIdentities(controller.signal)
  } catch (e) {
    keyError.value = errorMessage(e)
  } finally {
    loadingKeys.value = false
  }
}
void readKeys()

const steps = [
  { label: 'SSH login', title: 'Connect over SSH' },
  { label: 'Verify key', title: 'Verify the SSH host key' },
  { label: 'Connect', title: 'Review host' },
]
const hostKeyType = computed(() => {
  switch (scanned.value?.algorithm) {
    case 'ssh-ed25519': return 'ed25519'
    case 'ecdsa-sha2-nistp256': return 'ecdsa'
    case 'ssh-rsa': return 'rsa'
  }
})
const step = computed(() => inspection.value ? 2 : scanned.value ? 1 : 0)
const duplicate = computed(() => registry.value?.hosts.some(h => h.name === name.value))
const addressValid = computed(() => {
  const value = address.value
  if (value.includes(':')) return /^[a-fA-F0-9:.]+$/.test(value) && URL.canParse('http://[' + value + ']')
  return value.length <= 253 && value.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))
})
const portValid = computed(() => Number.isInteger(port.value) && port.value > 0 && port.value <= 65535)
const matches = computed(() => !!scanned.value && expected.value === scanned.value.fingerprint)
const change = computed(() => {
  const host = inspection.value
  if (!host || host.daemon === 'running') return null
  const supported = (host.os === 'Linux' && ['x86_64', 'aarch64'].includes(host.arch))
    || (host.os === 'macOS' && host.arch === 'arm64')
  if (!host.canInstall || !host.virtualization || !supported) return 'manual'
  return host.daemon === 'missing' ? 'install' : 'start'
})
const ready = computed(() => {
  if (busy.value || !validName(name.value) || duplicate.value || !addressValid.value || !validSshName(user.value)
    || !portValid.value || (identity.value && !identities.value.includes(identity.value))) return false
  if (!scanned.value) return true
  return matches.value && change.value !== 'manual' && (!change.value || consent.value)
})
const action = computed(() => {
  if (!scanned.value) return busy.value && !importing.value ? 'Scanning…' : 'Scan host key'
  if (!inspection.value) return busy.value ? 'Inspecting…' : 'Inspect host'
  if (busy.value) return 'Connecting…'
  if (change.value === 'install') return 'Install and connect'
  if (change.value === 'start') return 'Start and connect'
  return 'Connect and open'
})
const progress = computed(() => {
  if (change.value === 'install') return 'Installing sbxd and checking the connection…'
  if (change.value === 'start') return 'Starting sbxd and checking the connection…'
  return 'Probing sbxd and registering the host…'
})

function close() {
  if (!busy.value || !inspection.value) emit('close')
}

function back() {
  if (busy.value) return
  error.value = ''
  consent.value = false
  if (inspection.value) inspection.value = undefined
  else {
    scanned.value = undefined
    expected.value = ''
  }
  void nextTick(() => heading.value?.focus())
}

async function importAlias() {
  if (busy.value) return
  const alias = address.value
  busy.value = importing.value = true
  error.value = imported.value = ''
  try {
    const entry = await lookupAlias(alias, controller.signal)
    if (!name.value && validName(alias)) name.value = alias
    address.value = entry.address
    port.value = entry.port
    if (entry.user) user.value = entry.user
    imported.value = alias
  } catch (e) {
    error.value = errorMessage(e)
  } finally {
    busy.value = importing.value = false
  }
}

async function advance() {
  if (!ready.value) return
  busy.value = true
  error.value = ''
  try {
    if (!scanned.value) {
      scanned.value = await scanHost(address.value, port.value, controller.signal)
    } else {
      const login: HostLogin = {
        name: name.value, address: address.value, user: user.value, port: port.value,
        identity: identity.value || undefined, fingerprint: scanned.value.fingerprint,
      }
      if (!inspection.value) {
        inspection.value = await inspectHost(login, controller.signal)
      } else {
        const { host } = await connectHost(login, !!change.value && consent.value)
        if (!controller.signal.aborted) emit('connected', host)
        return
      }
    }
    await nextTick()
    heading.value?.focus()
  } catch (e) {
    error.value = errorMessage(e)
    consent.value = false
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <Dialog open title="Add host" :width="580" @close="close">
    <ol aria-label="Setup progress">
      <li v-for="({ label }, index) in steps" :key="label" :aria-current="step === index ? 'step' : undefined"
        :class="{ done: index < step }">
        <Icon v-if="index < step" name="check" :size="14" />{{ label }}
      </li>
    </ol>
    <form id="add-host" autocomplete="off" :aria-busy="busy" @submit.prevent="advance">
      <div>
        <h3 ref="heading" tabindex="-1">{{ steps[step]?.title }}</h3>
        <p v-if="!scanned" class="muted">The controller scans the host key before it signs in.</p>
        <p v-else class="endpoint mono">{{ user }}@{{ address }} · port {{ port }} · {{ identity || 'SSH agent' }}</p>
      </div>

      <template v-if="!scanned">
        <div class="field">
          <label for="host-name">Host name</label>
          <input id="host-name" v-model.trim="name" class="input mono" placeholder="build-west" required
            :disabled="busy" maxlength="32" autocapitalize="none" spellcheck="false" aria-describedby="host-name-help" />
          <p id="host-name-help" :class="duplicate || (name && !validName(name)) ? 'error' : 'hint'">
            {{ duplicate ? 'That name is already registered.' : 'Start with a lowercase letter. Use up to 32 lowercase letters, digits or hyphens. “local” is reserved.' }}
          </p>
        </div>
        <div class="endpoint-fields">
          <div class="field">
            <label for="host-address">SSH address</label>
            <input id="host-address" v-model.trim="address" class="input mono" required :disabled="busy" @input="imported = ''"
              placeholder="host.example.org" maxlength="253" autocapitalize="none" spellcheck="false" />
          </div>
          <div class="field">
            <label for="host-port">Port</label>
            <input id="host-port" v-model.number="port" type="number" min="1" max="65535" class="input mono"
              inputmode="numeric" required :disabled="busy" />
          </div>
        </div>
        <p v-if="imported" class="hint" role="status">Imported {{ imported }}. Review the address, port and user before scanning.</p>
        <div v-else class="alias">
          <span class="hint">Using an SSH alias? Enter it as the address.</span>
          <button type="button" class="btn btn-sm" :disabled="busy || !validSshName(address)" @click="importAlias">
            {{ importing ? 'Reading…' : 'Fill from SSH config' }}
          </button>
        </div>
        <p v-if="address && !addressValid && !validSshName(address)" class="danger-text">Enter a hostname or IP address without a user, scheme or port.</p>
        <p v-if="!portValid" class="danger-text">Enter a whole port number from 1 to 65535.</p>
        <div class="form-grid">
          <div class="field">
            <label for="host-user">SSH user</label>
            <input id="host-user" v-model.trim="user" class="input mono" placeholder="dev" required maxlength="128"
              :disabled="busy" autocapitalize="none" spellcheck="false" />
            <p v-if="user && !validSshName(user)" class="error">Enter the remote account name only.</p>
          </div>
          <div class="field">
            <label for="host-identity">Authentication</label>
            <select id="host-identity" v-model="identity" class="select" :disabled="busy">
              <option value="">SSH agent</option>
              <optgroup v-if="identities.length" label="Controller keys">
                <option v-for="key in identities" :key="key" :value="key">{{ key }}</option>
              </optgroup>
            </select>
          </div>
        </div>
        <div v-if="keyError" role="alert">
          Could not list controller keys. {{ keyError }} Use the SSH agent or
          <button type="button" class="btn btn-sm" :disabled="busy" @click="readKeys">Retry</button>
        </div>
        <p v-else class="muted">
          {{ loadingKeys ? 'Loading controller keys…' : 'Use the controller’s SSH agent or a key in ~/.ssh with a matching .pub file. Private keys stay on the controller.' }}
        </p>
      </template>

      <template v-else-if="!inspection">
        <div class="fingerprint">
          <strong><Icon name="lock" /> {{ scanned.algorithm }}</strong>
          <code>{{ scanned.fingerprint }}</code>
        </div>
        <p id="verify-help">
          Get the SHA256 fingerprint for this key from the host console or a trusted administrator.
          Never use the scan above as your source.
        </p>
        <details v-if="hostKeyType">
          <summary>How to check from the host console</summary>
          <p>Run this on the host through a trusted console. Enter just the value starting with SHA256 below.</p>
          <code>ssh-keygen -l -E sha256 -f /etc/ssh/ssh_host_{{ hostKeyType }}_key.pub</code>
        </details>
        <div class="field">
          <label for="host-expected">Fingerprint from a trusted source</label>
          <input id="host-expected" v-model.trim="expected" class="input mono" placeholder="SHA256:…"
            aria-describedby="verify-help comparison" required :disabled="busy" autocapitalize="none" spellcheck="false" />
          <div id="comparison" role="status">
            <p v-if="matches" class="ok">Fingerprints match. The controller can now sign in and inspect the host without installing anything.</p>
            <p v-else-if="expected.length >= scanned.fingerprint.length" class="danger-text">Fingerprints do not match. Stop and verify the host independently.</p>
            <p v-else-if="expected" class="muted">Enter the full fingerprint, including the SHA256 prefix.</p>
          </div>
        </div>
      </template>

      <template v-else>
        <dl>
          <dt>Operating system</dt><dd>{{ inspection.os }} · {{ inspection.arch }}</dd>
          <dt>Kernel</dt><dd class="mono">{{ inspection.kernel }}</dd>
          <dt>Virtualization</dt><dd :class="inspection.virtualization ? 'ok' : 'warning'">{{ inspection.virtualization ? 'Available' : 'Unavailable' }}</dd>
          <dt>sbxd</dt><dd :class="change ? 'warning' : 'ok'">{{ inspection.daemon }}</dd>
        </dl>
        <p v-if="inspection.issue" class="warning">{{ inspection.issue }}</p>
        <template v-if="change === 'manual'">
          <p v-if="!inspection.issue">Automatic setup requires Linux with KVM and user systemd, or a signed-in Apple Silicon Mac.</p>
          <p>Go back and inspect again after resolving the issue or starting sbxd manually.</p>
        </template>
        <template v-else>
          <label v-if="change" class="check">
            <input v-model="consent" type="checkbox" required :disabled="busy" />
            <span v-if="change === 'install'">Install and start sbxd from a checksum-verified bundle. Enable the {{ inspection.os === 'macOS' ? 'LaunchAgent' : 'systemd user service' }} for <code>{{ user }}</code>.</span>
            <span v-else>Start sbxd for <code>{{ user }}</code>. If it has been removed, install the verified bundle first.</span>
          </label>
          <p v-if="busy" role="status">{{ progress }} Keep this tab open.</p>
          <p v-else>The controller will probe sbxd, register <strong>{{ name }}</strong> and open its workspace in this tab.</p>
        </template>
      </template>
      <p v-if="error" class="danger-text" role="alert">{{ error }}</p>
    </form>
    <template #footer>
      <div class="controls">
        <button v-if="step" type="button" class="btn" :disabled="busy" @click="back">Back</button>
        <button v-else type="button" class="btn" @click="close">Cancel</button>
        <button type="submit" form="add-host" class="btn btn-primary" :disabled="!ready" aria-live="polite">
          {{ action }}
        </button>
      </div>
    </template>
  </Dialog>
</template>

<style scoped>
.alias { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:6px }
ol, form, .endpoint-fields, dl { display:grid; margin:0; padding:0; gap:var(--sp-4) }
ol { list-style:none; grid-template-columns:repeat(3, 1fr); gap:6px; margin-bottom:var(--sp-5) }
li, .fingerprint strong, .controls { display:flex; align-items:center; gap:6px }
li { font-weight:600; color:var(--muted); font-size:var(--fs-sm); padding-bottom:8px; border-bottom:2px solid var(--rule-strong) }
li[aria-current] { color:var(--text); border-color:var(--green) }
.done, .ok { color:var(--green) }
.done { border-color:var(--green-deep) }
.warning { color:var(--amber) }
form { overflow-wrap:anywhere; font-size:var(--fs-md) }
h3 { font-size:var(--fs-lg); margin-bottom:5px }
.endpoint { color:var(--text-2) }
.endpoint-fields { grid-template-columns:minmax(0, 1fr) 94px; gap:var(--sp-3) }
.field, .form-grid, form > * { min-width:0 }
.fingerprint, dl { background:var(--bg); border-radius:var(--radius); padding:var(--sp-4) }
.fingerprint strong { color:var(--text-2); font-size:var(--fs-sm); margin-bottom:6px }
.fingerprint code { display:block; font-size:var(--fs-md) }
summary { cursor:pointer; font-weight:600; font-size:var(--fs-sm) }
details p { color:var(--text-2); margin:8px 0; font-size:var(--fs-sm) }
dl { grid-template-columns:auto 1fr; gap:10px 16px }
dt { color:var(--muted) }
dd { margin:0; text-align:right }
.check input { flex:none; margin:0 }
.controls { width:100%; flex-wrap:wrap; justify-content:space-between }
@media (max-width:400px) {
  li { font-size:var(--fs-xs); gap:2px }
  dl { grid-template-columns:1fr 1fr; gap:8px }
  .controls .btn { padding:0 8px }
}
</style>
