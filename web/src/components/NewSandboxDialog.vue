<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { rpc } from '../api/client'
import type { CreateRequest, Sandbox } from '../api/types'
import { useAction } from '../composables/useAction'
import { useMe } from '../composables/useMe'
import { usePolicies } from '../composables/usePolicies'
import Dialog from './Dialog.vue'

const props = defineProps<{ open: boolean }>()
const emit = defineEmits<{ close: []; created: [sandbox: Sandbox] }>()

const TEMPLATES = [
  { id: 'claude', label: 'Claude' },
  { id: 'codex', label: 'Codex' },
  { id: 'gemini', label: 'Gemini' },
  { id: 'base', label: 'Base' },
] as const
const MEMORY = [0, 2048, 4096, 8192, 16384]

const { hosted } = useMe()
const { policies, defaultPolicy } = usePolicies()
const { run, isBusy } = useAction()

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

watch(
  () => props.open,
  (o) => {
    if (o) {
      submitted.value = false
    }
  },
)

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/
const IDLE_RE = /^(off|(\d+[smhd])+)$/

const errors = computed(() => {
  const e: Partial<Record<'name' | 'workspace' | 'repository' | 'idleStop' | 'cpus', string>> = {}
  if (form.name && !NAME_RE.test(form.name)) e.name = 'Letters, digits, dot, dash and underscore; start with a letter or digit.'
  if (!hosted.value) {
    if (!form.workspace.trim()) e.workspace = 'Required: the folder on this machine the agent works in.'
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
  submitted.value = true
  if (!valid.value) return
  const body: CreateRequest = { template: form.template }
  if (form.name) body.name = form.name.trim()
  if (form.policy) body.policy = form.policy
  if (form.cpus > 0) body.cpus = form.cpus
  if (form.memoryMib > 0) body.memoryMib = String(form.memoryMib)
  if (form.idleStop.trim()) body.idleStop = form.idleStop.trim()
  const query: Record<string, string> = {}
  if (hosted.value) {
    if (form.repository.trim()) query.repository = form.repository.trim()
  } else {
    body.workspace = form.workspace.trim()
    if (form.gitClone) body.gitClone = true
  }
  const r = await run(
    'create',
    () => rpc<Sandbox>('Sandboxes', 'Create', body, { query }),
    (s) => `Created ${s.name ?? 'sandbox'}`,
  )
  if (r.ok) {
    form.name = ''
    emit('created', r.value)
  }
}
</script>

<template>
  <Dialog
    :open="open"
    title="New sandbox"
    description="A microVM with its own disk, network policy and secrets."
    :width="600"
    @close="emit('close')"
  >
    <form id="new-sandbox" class="form" novalidate @submit.prevent="submit">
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
          <label for="ns-workspace">Workspace path</label>
          <input
            id="ns-workspace"
            v-model="form.workspace"
            class="input mono"
            placeholder="/Users/you/code/project"
            autocomplete="off"
            spellcheck="false"
            required
            :aria-invalid="!!show('workspace')"
            aria-describedby="ns-workspace-hint"
          />
          <span v-if="show('workspace')" class="error">{{ show('workspace') }}</span>
          <span v-else id="ns-workspace-hint" class="hint">Mounted into the sandbox at the same path.</span>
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
            <option value="">Default{{ defaultPolicy?.name ? ` (${defaultPolicy.name})` : '' }}</option>
            <option v-for="p in policies" :key="p.name" :value="p.name">{{ p.name }}{{ p.builtin ? ' · built-in' : '' }}</option>
          </select>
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
      <button type="button" class="btn" @click="emit('close')">Cancel</button>
      <button type="submit" form="new-sandbox" class="btn btn-primary" :disabled="isBusy('create')">
        {{ isBusy('create') ? 'Creating…' : 'Create sandbox' }}
      </button>
    </template>
  </Dialog>
</template>

<style scoped>
.form {
  display: flex;
  flex-direction: column;
  gap: var(--sp-5);
}
fieldset {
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
