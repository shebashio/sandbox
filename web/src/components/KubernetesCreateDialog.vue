<script setup lang="ts">
import { ref, computed, toRefs } from 'vue'
import { validSandboxName, type ClusterTemplate } from '../api/kubernetes'
import type { Workspace } from '../composables/useClusterTargets'
import { diskRetention, providerNotice } from '../composables/useClusterWorkspace'
import SandboxNameField from './SandboxNameField.vue'
import SandboxTemplatePicker from './SandboxTemplatePicker.vue'
import Dialog from './Dialog.vue'

const props = defineProps<{ workspace: Workspace }>()
const emit = defineEmits<{ close: []; created: [id: string] }>()
const { cluster, submit } = props.workspace
const { sandboxes, inventory, locked, full, submitting, submitError, failure, uncertain } = toRefs(props.workspace)
const name = ref('')
const template = ref<ClusterTemplate>('base')
const newNameError = computed(() => {
  if (!name.value) return ''
  if (!validSandboxName(name.value)) return 'Start with a lowercase letter. Use up to 32 lowercase letters, digits or hyphens.'
  if (sandboxes.value.some(s => s.name === name.value)) return 'That name is already in use on this cluster.'
  return ''
})

async function create() {
  if (!inventory.value || locked.value || full.value || !name.value || newNameError.value) return
  const options = inventory.value.templates
  if (options ? !options.includes(template.value) : template.value !== 'base') return
  const op = await submit({ action: 'create', name: name.value, ...(options && { template: template.value }) })
  if (op) emit('created', op.sandboxId)
  if (op || uncertain.value) emit('close')
}
</script>

<template>
  <Dialog :open="true" title="New sandbox" :width="600" :description="'Kubernetes · ' + cluster.name + ' · New sandboxes start automatically.'" @close="!submitting && emit('close')">
    <form id="kube-create-form" class="field" @submit.prevent="create">
      <SandboxTemplatePicker v-if="inventory?.templates" id="kube-template" v-model="template"
        :choices="inventory.templates" :disabled="submitting" aria-describedby="kube-template-hint kube-network">
        <p id="kube-template-hint" class="hint">
          <template v-if="template === 'base'">Ubuntu 24.04 with a shell only.</template>
          <template v-else>Open Terminal to launch the <code>{{ template }}</code> agent.</template>
        </p>
      </SandboxTemplatePicker>
      <SandboxNameField id="kube-name" v-model="name" required :disabled="submitting" :error="newNameError"
        hint="Start with a lowercase letter. Use up to 32 lowercase letters, digits or hyphens." />
      <p id="kube-network" class="retention" aria-live="polite">
        <template v-if="inventory?.policy === 'agent-https' && inventory.templates && template !== 'base'">
          <strong>agent-https</strong> · {{ providerNotice }}
        </template>
        <template v-else-if="inventory?.templates && template !== 'base'">
          <strong>deny-all</strong> · Agents are offline and cannot reach model APIs.
        </template>
        <template v-else><strong>deny-all</strong> · This sandbox starts offline.</template>
      </p>
      <p v-if="inventory?.saveMode === 'disk'" class="retention">
        Save closes terminals, saves processes to disk and releases compute. {{ diskRetention }}
      </p>
      <p v-else class="retention">Only the encrypted <code>/workspace</code> survives a stop. Changes elsewhere are discarded.</p>
      <p v-if="submitError || failure" role="alert" class="danger-text">{{ submitError || failure }}</p>
      <p v-else-if="inventory?.available !== undefined" role="status">{{ workspace.capacityLabel }}</p>
      <p v-else-if="full" role="status">The cluster is at capacity.</p>
    </form>
    <template #footer>
      <button class="btn" :disabled="submitting" @click="emit('close')">Cancel</button>
      <button class="btn btn-primary" data-testid="kube-create" form="kube-create-form" type="submit"
        :disabled="locked || full || !name || !!newNameError">{{ submitting ? 'Submitting…' : 'Create and start' }}</button>
    </template>
  </Dialog>
</template>

<style scoped>
form { gap:var(--sp-4) }
.retention { color:var(--text-2); font-size:var(--fs-sm) }
</style>
