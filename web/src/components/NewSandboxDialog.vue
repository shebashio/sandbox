<script setup lang="ts">
import { remote } from '../api/target'
import { computed, onBeforeUnmount, reactive, ref, watch } from 'vue'
import { downloadBlueprint, listBlueprints, memoryOptions as MEMORY, parseBlueprint, saveBlueprint, type Blueprint } from '../api/blueprints'
import type { CreateRequest, Sandbox } from '../api/types'
import { creation, submitCreation } from '../composables/useSandboxCreation'
import CreationProgress from './CreationProgress.vue'
import { useMe } from '../composables/useMe'
import { usePolicies } from '../composables/usePolicies'
import { toast } from '../composables/useToasts'
import Dialog from './Dialog.vue'

const props = defineProps<{ open: boolean; blueprint?: Blueprint; expandBlueprints?: boolean }>()
const emit = defineEmits<{ close: []; saved: []; created: [sandbox: Sandbox] }>()

const TEMPLATES = [
  { id: 'claude', label: 'Claude' },
  { id: 'codex', label: 'Codex' },
  { id: 'gemini', label: 'Gemini' },
  { id: 'base', label: 'Base' },
] as const

const { hosted } = useMe()
const { policies, defaultPolicy, loaded: policiesLoaded, error: policyError } = usePolicies()
const noDefault = computed(() => !hosted.value && policiesLoaded?.value && !policyError.value && !defaultPolicy.value)
const failure = ref('')
const failedSandbox = ref<Sandbox>()
let restoreFailedDraft = false
function hideProgress() {
  if (creation.value) creation.value.background = true
}
function close() {
  hideProgress()
  emit('close')
}
onBeforeUnmount(hideProgress)

const form = reactive({
  template: 'claude' as string,
  name: '',
  policy: '',
  cpus: 0,
  memoryMib: 0,
  workspace: '',
  gitClone: false,
  repository: '',
  idleStop: '',
})
const submitted = ref(false)

const choices = ref<Blueprint[]>([])
const blueprintName = ref('')
const notice = ref('')
const saving = ref(false)

function apply(b: Blueprint) {
  const { template, cpus, memoryMib, policy, idleStop } = b
  Object.assign(form, { template, cpus, memoryMib, policy, idleStop, gitClone: !hosted.value && b.gitClone,
    workspace: '', name: '', repository: '' })
  blueprintName.value = b.name
  submitted.value = false
  notice.value = hosted.value && b.gitClone ? 'Hosted sandboxes ignore local clone settings.' : ''
}

function choose(event: Event) {
  const select = event.target as HTMLSelectElement
  const b = choices.value.find(item => item.name === select.value)
  if (b) apply(b)
  select.value = ''
}

async function importFile(event: Event) {
  const input = event.target as HTMLInputElement
  const file = input.files?.[0]
  input.value = ''
  if (!file) return
  try {
    if (file.size > 4096) throw Error('Blueprint exceeds 4 KiB.')
    apply(parseBlueprint(await file.text()))
  } catch (e) { notice.value = String(e) }
}

async function save(download: boolean) {
  saving.value = true
  try {
    const { template, cpus, memoryMib, policy, gitClone } = form
    const b = parseBlueprint(JSON.stringify({ name: blueprintName.value, template, cpus, memoryMib,
      policy, gitClone, idleStop: form.idleStop.trim() }))
    if (download) {
      downloadBlueprint(b)
      notice.value = 'Exported ' + b.name
    } else {
      await saveBlueprint(b)
      choices.value.push(b)
      notice.value = 'Saved ' + b.name
      emit('saved')
    }
  } catch (e) { notice.value = String(e) }
  finally { saving.value = false }
}

watch(
  () => props.open,
  async (open, wasOpen, cleanup) => {
    if (!open) {
      if (wasOpen) hideProgress()
      return
    }
    if (creation.value) return
    if (restoreFailedDraft) {
      restoreFailedDraft = false
      return
    }
    failure.value = ''
    failedSandbox.value = undefined
    submitted.value = false
    notice.value = blueprintName.value = ''
    choices.value = []
    if (props.blueprint) apply(props.blueprint)
    else Object.assign(form, { workspace: '', repository: '', name: '' })
    if (hosted.value) return
    let active = true
    cleanup(() => { active = false })
    try {
      const items = await listBlueprints()
      if (active) choices.value = items
    } catch (e) { if (active) notice.value = String(e) }
  },
  { immediate: true },
)

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/
const IDLE_RE = /^(off|(\d+[smhd])+)$/

const errors = computed(() => {
  const e: Partial<Record<'name' | 'workspace' | 'repository' | 'idleStop' | 'cpus', string>> = {}
  if (form.name && !NAME_RE.test(form.name)) e.name = 'Letters, digits, dot, dash and underscore; start with a letter or digit.'
  if (!hosted.value) {
    if (!form.workspace.trim()) e.workspace = remote ? 'Enter an absolute path on ' + remote.name : 'Required: the folder on this machine the agent works in.'
    else if (!form.workspace.trim().startsWith('/')) e.workspace = 'Use an absolute path, e.g. /Users/you/code/project.'
  } else if (form.repository.trim()) {
    try {
      const u = new URL(form.repository.trim())
      if (u.protocol !== 'https:') e.repository = 'Only https:// repository URLs are accepted.'
    } catch {
      e.repository = 'Not a valid URL.'
    }
  }
  if (form.idleStop && !IDLE_RE.test(form.idleStop.trim())) e.idleStop = 'A duration such as 30m, 2h, 1h30m, or off.'
  if (!Number.isInteger(form.cpus) || form.cpus < 0 || form.cpus > 64) e.cpus = '0 (default) to 64.'
  return e
})
const valid = computed(() => Object.keys(errors.value).length === 0)
const show = (k: keyof typeof errors.value) => (submitted.value ? errors.value[k] : undefined)

async function submit() {
  if (creation.value) return
  failure.value = ''
  failedSandbox.value = undefined
  submitted.value = true
  if (!valid.value) return
  const body: CreateRequest = { template: form.template }
  if (form.name) body.name = form.name.trim()
  if (form.policy) body.policy = form.policy
  if (form.cpus > 0) body.cpus = form.cpus
  if (form.memoryMib > 0) body.memoryMib = String(form.memoryMib)
  if (form.idleStop.trim()) body.idleStop = form.idleStop.trim()
  if (!hosted.value) {
    body.workspace = form.workspace.trim()
    if (form.gitClone) body.gitClone = true
  }
  const outcome = await submitCreation(body, hosted.value ? form.repository.trim() : undefined)
  if (!outcome) return
  if (outcome.error || !outcome.sandbox) {
    restoreFailedDraft = !props.open
    failure.value = outcome.error || 'Could not confirm sandbox setup.'
    failedSandbox.value = outcome.sandbox
    return
  }
  if (!props.open) return
  form.name = ''
  if (outcome.message) toast(outcome.message, outcome.sandbox.reused || outcome.cloneQueued ? 'info' : 'success')
  emit('created', outcome.sandbox)
}
</script>

<template>
  <Dialog
    :open="open"
    title="New sandbox"
    :description="creation ? undefined : 'New sandboxes start automatically. Existing sandboxes open without changing their state.'"
    :width="600"
    @close="close"
  >
    <CreationProgress v-if="creation" />
    <form v-show="!creation" id="new-sandbox" class="form" novalidate @submit.prevent="submit">
      <details :open="expandBlueprints">
        <summary>Blueprints{{ blueprintName ? ' · ' + blueprintName : '' }}</summary>
        <div class="field">
          <span class="hint"><template v-if="remote">Blueprints are stored on the controller. </template>Only template, resources, policy, idle stop and local clone preference are saved. Applying clears workspace, repository and sandbox name.</span>
          <select v-if="!hosted && choices.length" class="select" aria-label="Apply blueprint" @change="choose">
            <option value="">Apply saved settings…</option>
            <option v-for="b in choices" :key="b.name" :value="b.name">{{ b.name }}</option>
          </select>
          <label>Import JSON <input type="file" accept=".json" @change="importFile" /></label>
          <label for="bp-name">Blueprint name</label>
          <input id="bp-name" v-model="blueprintName" class="input" placeholder="dev" @keydown.enter.prevent />
          <div>
            <button v-if="!hosted" type="button" class="btn" :disabled="saving" @click="save(false)">Save blueprint</button>
            <button type="button" class="btn" @click="save(true)">Export JSON</button>
          </div>
        </div>
      </details>
      <span v-if="notice" role="status" class="hint">{{ notice }}</span>
      <fieldset class="field">
        <legend class="label">Agent template</legend>
        <div class="segmented" role="radiogroup" aria-label="Agent template">
          <button
            v-for="t in TEMPLATES"
            :key="t.id"
            type="button"
            role="radio"
            :aria-checked="form.template === t.id"
            @click="form.template = t.id"
          >
            {{ t.label }}
          </button>
        </div>
      </fieldset>

      <div class="form-grid">
        <div v-if="!hosted" class="field span-2">
          <label for="ns-workspace">Workspace path{{ remote ? ' on ' + remote.name : '' }}</label>
          <input
            id="ns-workspace"
            v-model="form.workspace"
            class="input mono"
            :placeholder="remote ? '/home/user/project' : '/Users/you/code/project'"
            autocomplete="off"
            spellcheck="false"
            required
            :aria-invalid="!!show('workspace')"
            aria-describedby="ns-workspace-hint"
          />
          <span v-if="show('workspace')" id="ns-workspace-hint" class="error">{{ show('workspace') }}</span>
          <span v-else id="ns-workspace-hint" class="hint"><template v-if="remote">Use an absolute path on remote host {{ remote.name }}. </template>{{ form.gitClone ? 'The sandbox works on a separate Git clone.' : 'Mounted into the sandbox at the same path.' }}</span>
          <label class="check">
            <input v-model="form.gitClone" type="checkbox" />
            Clone the repository instead of mounting it
          </label>
        </div>
        <div v-else class="field span-2">
          <label for="ns-repo">Repository <span class="muted">(optional)</span></label>
          <input
            id="ns-repo"
            v-model="form.repository"
            class="input mono"
            type="url"
            placeholder="https://github.com/org/repo.git"
            autocomplete="off"
            spellcheck="false"
            :aria-invalid="!!show('repository')"
          />
          <span v-if="show('repository')" class="error">{{ show('repository') }}</span>
          <span v-else class="hint">Cloned inside the sandbox after it starts.</span>
        </div>

        <div class="field">
          <label for="ns-name">Name <span class="muted">(optional)</span></label>
          <input
            id="ns-name"
            v-model="form.name"
            class="input"
            :placeholder="hosted ? `${form.template}` : `<folder>-${form.template}`"
            autocomplete="off"
            spellcheck="false"
            :aria-invalid="!!show('name')"
          />
          <span v-if="show('name')" class="error">{{ show('name') }}</span>
        </div>
        <div class="field">
          <label for="ns-policy">Egress policy</label>
          <select id="ns-policy" v-model="form.policy" class="select">
            <option v-if="noDefault" value="">No default · network off</option>
            <option v-else value="">Default{{ defaultPolicy?.name ? ` (${defaultPolicy.name})` : '' }}</option>
            <option v-if="form.policy && !policies.some(p => p.name === form.policy)" :value="form.policy">{{ form.policy }} (unavailable)</option>
            <option v-for="p in policies" :key="p.name" :value="p.name">{{ p.name }}{{ p.builtin ? ' · built-in' : '' }}</option>
          </select>
          <span v-if="!form.policy && noDefault" class="policy-hint">No network access. Choose a policy here for this sandbox only.</span>
          <span v-if="policyError" class="error">{{ policyError }}</span>
        </div>
        <div class="field">
          <label for="ns-cpus">CPUs</label>
          <input
            id="ns-cpus"
            v-model.number="form.cpus"
            class="input num"
            type="number"
            min="0"
            max="64"
            step="1"
            :aria-invalid="!!show('cpus')"
          />
          <span v-if="show('cpus')" class="error">{{ show('cpus') }}</span>
          <span v-else class="hint">0 uses the daemon default.</span>
        </div>
        <div class="field">
          <label for="ns-mem">Memory</label>
          <select id="ns-mem" v-model.number="form.memoryMib" class="select">
            <option v-for="m in MEMORY" :key="m" :value="m">{{ m === 0 ? 'Default' : `${m / 1024} GiB` }}</option>
          </select>
        </div>
        <div class="field span-2">
          <label for="ns-idle">Idle auto-stop <span class="muted">(optional)</span></label>
          <input
            id="ns-idle"
            v-model="form.idleStop"
            class="input mono"
            placeholder="daemon default"
            autocomplete="off"
            :aria-invalid="!!show('idleStop')"
          />
          <span v-if="show('idleStop')" class="error">{{ show('idleStop') }}</span>
          <span v-else class="hint">Save and stop after this long with no session open: 30m, 2h, or off.</span>
        </div>
      </div>
    </form>
    <template #footer>
      <div class="submit-area">
        <p v-if="failure && !creation" role="alert" class="danger-text">{{ failure }}</p>
        <div class="actions">
          <button type="button" class="btn" @click="close">{{ creation ? 'Hide' : 'Cancel' }}</button>
          <button v-if="failedSandbox && !creation" type="button" class="btn" @click="emit('created', failedSandbox)">
            Open {{ failedSandbox.name || failedSandbox.id }}
          </button>
          <button v-show="!creation" type="submit" form="new-sandbox" class="btn btn-primary" :disabled="!!creation">
            Create and start
          </button>
        </div>
      </div>
    </template>
  </Dialog>
</template>

<style scoped>
.submit-area { min-width:0; flex:1 }
.submit-area p { margin:0 0 12px; max-height:6em; overflow:auto; overflow-wrap:anywhere }
.actions { display:flex; flex-wrap:wrap; justify-content:flex-end; gap:var(--sp-2) }
.actions button { max-width:100%; white-space:normal; overflow-wrap:anywhere; height:auto; min-height:36px }
.policy-hint { color:var(--amber); font-size:var(--fs-sm) }
details { padding:12px; border:1px solid var(--rule); border-radius:var(--radius); min-width:0 }
details .field { margin-top:10px; gap:9px }
details .field > div { display:flex; gap:8px; flex-wrap:wrap }
details input[type=file] { max-width:100% }
summary { cursor:pointer; font-weight:600; overflow-wrap:anywhere }
.form {
  display: flex;
  flex-direction: column;
  gap: var(--sp-5);
}
summary { cursor: pointer; font-weight: 600; }
details[open] summary { margin-bottom: var(--sp-3); }
.segmented { display:grid; grid-template-columns: repeat(4, 1fr) }
.segmented button { padding:0 3px; height:36px }
fieldset {
  min-width:0;
  margin: 0;
  padding: 0;
  border: 0;
}
legend {
  margin-bottom: 6px;
  font-size: var(--fs-sm);
  font-weight: 600;
  color: var(--text-2);
}
.check {
  margin-top: 4px;
}
</style>
