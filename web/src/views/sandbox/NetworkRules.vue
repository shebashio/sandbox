<script setup lang="ts">
import { computed, inject, onScopeDispose, ref, watch } from 'vue'
import { routeLocationKey } from 'vue-router'
import { ApiError, rpc } from '../../api/client'
import type { AddRulesRequest, AddRulesResponse, PolicyRule, RemoveRulesRequest, RemoveRulesResponse } from '../../api/types'
import Dialog from '../../components/Dialog.vue'
import Icon from '../../components/Icon.vue'
import { useAction } from '../../composables/useAction'
import type { ClusterDetail } from '../../composables/useClusterDetail'
import { confirm, useConfirmState } from '../../composables/useConfirm'
import { ruleHost, useSandboxPolicy } from '../../composables/useSandboxPolicy'
import { clusterRuleTarget } from '../../lib/network'

const props = defineProps<{
  cluster: Pick<ClusterDetail, 'name' | 'operator' | 'box'>
  unavailable: string
  busy: boolean
}>()
const emit = defineEmits<{ reauthorize: [] }>()
const { name: clusterName, box: { id: sandbox, name } } = props.cluster
const { policy, rules, inherited, allowCount, denyCount, loading, error, refresh } =
  useSandboxPolicy(() => props.cluster.box, () => props.cluster)
const route = inject(routeLocationKey, null)
const expanded = ref(route?.hash === '#network-rules')
const { run, isBusy } = useAction()
const writing = computed(() => isBusy('rules'))
defineExpose({ refresh, writing })

const { pending, answer } = useConfirmState()
let confirmation: typeof pending.value = null
let disposed = false
const locked = computed(() => disposed || !policy.value || props.busy || writing.value ||
  !props.cluster.operator || !!props.unavailable || props.cluster.name !== clusterName ||
  props.cluster.box.id !== sandbox || props.cluster.box.name !== name)
const editing = ref(false)
const original = ref<PolicyRule>()
const input = ref('')
const host = computed(() => input.value.trim())
const allow = ref(true)
const decision = computed(() => allow.value ? 'DECISION_ALLOW' : 'DECISION_DENY')
const validation = computed(() => {
  if (!host.value) return ''
  if (!clusterRuleTarget({ host: host.value })) return 'Enter one lowercase public host without a URL, port, IP address or wildcard.'
  if (rules.value.some(r => r.sandboxId && r.id !== original.value?.id && r.resource === host.value)) {
    return 'This host already has an override. Edit that rule instead.'
  }
  return ''
})
const canSave = computed(() => editing.value && !locked.value && !!host.value && !validation.value &&
  (original.value?.resource !== host.value || original.value.decision !== decision.value))

function cancel() {
  editing.value = false
  if (confirmation && pending.value === confirmation) answer(false)
}
watch(locked, value => { if (value) cancel() }, { flush: 'sync' })
onScopeDispose(() => { disposed = true; cancel() })

function edit(rule?: PolicyRule) {
  if (locked.value || (rule && rule.sandboxId !== sandbox)) return
  original.value = rule
  input.value = rule?.resource ?? ''
  allow.value = !rule || rule.decision === 'DECISION_ALLOW'
  editing.value = true
}

function fallback(host: string) {
  return inherited.value.has(host) ? 'The default policy will allow HTTPS to ' + host + '.'
    : 'The default policy will block ' + host + '.'
}

async function change(resource: string, action: 'remove' | 'DECISION_ALLOW' | 'DECISION_DENY', id?: string) {
  if (disposed || locked.value || !clusterRuleTarget({ host: resource })) return
  if (id && !rules.value.some(r => r.id === id && r.sandboxId === sandbox)) return
  const message = action === 'remove' ? 'Removed override for ' : action === 'DECISION_ALLOW' ? 'Allowed ' : 'Blocked '
  await run('rules', async () => {
    try {
      if (action === 'remove') {
        if (!id) throw new Error('Select a sandbox override to remove.')
        const body: RemoveRulesRequest = { sandbox, id }
        await rpc<RemoveRulesResponse>('Policies', 'RemoveRules', body, { query: { cluster: clusterName } })
      } else {
        const body: AddRulesRequest = { sandbox, resources: [resource], decision: action }
        await rpc<AddRulesResponse>('Policies', 'AddRules', body, {
          query: id ? { cluster: clusterName, replaceId: id } : { cluster: clusterName },
        })
      }
    } catch (e) {
      if (!disposed && e instanceof ApiError && [403, 404].includes(e.status)) emit('reauthorize')
      throw e
    }
  }, message + resource + ' on ' + name + ' (' + clusterName + ')')
  // Even a conflict or lost reply may mean a different rule is now in force.
  if (!disposed) refresh()
}

function save() {
  if (!canSave.value) return
  editing.value = false
  expanded.value = true
  void change(host.value, decision.value, original.value?.id)
}

async function toggle(rule: PolicyRule) {
  if (locked.value) return
  const resource = ruleHost(rule)
  const inheritedRule = !rule.sandboxId
  const label = inheritedRule ? 'Block host' : inherited.value.has(resource) ? 'Restore default' : 'Remove rule'
  const result = confirm({
    title: label + '?',
    confirmLabel: label,
    detail: resource + ':443',
    message: `This affects only ${name} on ${clusterName}. ` + (inheritedRule
      ? 'Block HTTPS to this host until you restore the default rule.' : fallback(resource)),
    danger: true,
  })
  confirmation = pending.value
  const confirmed = await result
  if (!confirmed || disposed || !rules.value.includes(rule)) return
  if (inheritedRule) await change(resource, 'DECISION_DENY')
  else if (rule.id) await change(resource, 'remove', rule.id)
}
</script>

<template>
  <section id="network-rules" class="card rules" aria-label="Network rules" :aria-busy="loading || writing">
    <div class="heading">
      <button type="button" class="disclosure" :aria-expanded="expanded" aria-controls="sandbox-rules" @click="expanded = !expanded">
        <Icon name="chevron" :class="{ expanded }" />
        <strong>Network rules</strong>
        <span v-if="busy || writing" role="status" class="muted">Updating…</span>
        <span v-else-if="policy" class="muted num">{{ policy.name }} · {{ allowCount }} allow · {{ denyCount }} deny</span>
        <span v-else-if="loading" class="muted">Loading…</span>
      </button>
      <button type="button" class="icon-btn" aria-label="Refresh rules" title="Refresh rules"
        :disabled="loading || writing || busy" @click="refresh"><Icon name="refresh" /></button>
      <button v-if="cluster.operator" type="button" class="btn btn-sm" :disabled="locked" @click="edit()">
        <Icon name="plus" :size="14" /> Add rule
      </button>
    </div>
    <p v-if="error" role="alert" class="danger-text note">{{ error }}</p>
    <div v-show="expanded" id="sandbox-rules">
      <p v-if="policy" class="muted note">
        {{ rules.length ? 'Overrides take priority over inherited rules.' : 'No rules yet.' }}
        {{ allowCount ? 'Access is limited to HTTPS on port 443 for allowed hosts.' : 'All outbound traffic is blocked.' }}
      </p>
      <p v-if="unavailable" class="muted note">{{ unavailable }}</p>
      <ul v-if="rules.length" aria-label="Effective HTTPS rules">
        <li v-for="r in rules" :key="r.id">
          <strong :class="{ 'danger-text': r.decision === 'DECISION_DENY' }">{{ r.decision === 'DECISION_DENY' ? 'Deny' : 'Allow' }}</strong>
          <div class="host">
            <span class="mono" :title="r.id">{{ ruleHost(r) }}:443</span>
            <span class="muted">{{ !r.sandboxId ? 'Inherited from ' + policy?.name
              : inherited.has(ruleHost(r)) ? 'Override · default allows' : 'Sandbox override' }}</span>
          </div>
          <div v-if="cluster.operator" class="actions">
            <button v-if="r.sandboxId" type="button" class="btn btn-sm" :disabled="locked" @click="edit(r)">Edit</button>
            <button type="button" class="btn btn-sm" :disabled="locked" @click="toggle(r)">{{
              !r.sandboxId ? 'Block host' : inherited.has(ruleHost(r)) ? 'Restore default' : 'Remove'
            }}</button>
          </div>
        </li>
      </ul>
    </div>
    <Dialog v-if="editing" :open="editing" :title="original ? 'Edit rule' : 'Add rule'"
      :description="`Applies only to ${name} on ${clusterName} over HTTPS (port 443).`" @close="cancel">
      <form id="network-rule-form" @submit.prevent="save">
        <div class="field">
          <label for="rule-host">Host</label>
          <input id="rule-host" v-model="input" class="input mono" placeholder="registry.npmjs.org" autofocus
            autocomplete="off" spellcheck="false" autocapitalize="none" aria-describedby="rule-hint" :aria-invalid="!!validation" />
          <span id="rule-hint" :class="validation ? 'error' : 'hint'" aria-live="polite">{{ validation || 'Enter one exact public DNS name.' }}</span>
        </div>
        <div class="segmented" role="group" aria-label="Decision">
          <button type="button" :aria-pressed="allow" @click="allow = true">Allow</button>
          <button type="button" :aria-pressed="!allow" @click="allow = false">Deny</button>
        </div>
        <p v-if="original?.resource && host !== original.resource" class="muted">{{ fallback(original.resource) }}</p>
        <p v-if="inherited.has(host)" class="muted">This overrides the inherited allow rule for {{ host }}.</p>
      </form>
      <template #footer>
        <button type="button" class="btn" @click="cancel">Cancel</button>
        <button type="submit" form="network-rule-form" class="btn btn-accent" :disabled="!canSave">{{ original ? 'Save changes' : 'Add rule' }}</button>
      </template>
    </Dialog>
  </section>
</template>

<style scoped>
.rules {
  margin-bottom: var(--sp-4);
  font-size: var(--fs-sm);
}
.heading, .disclosure, li, .actions {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
}
.heading, li {
  padding: var(--sp-3) var(--sp-4);
}
.disclosure {
  flex: 1;
  min-width: 0;
  padding: 0;
  background: none;
  border: 0;
  font: inherit;
  color: inherit;
  flex-wrap: wrap;
  text-align: left;
  cursor: pointer;
}
.expanded {
  transform: rotate(90deg);
}
.note {
  margin: 0 var(--sp-4) var(--sp-3);
}
ul {
  max-height: 38vh;
  overflow: auto;
  margin: 0;
  padding: 0;
}
li {
  border-top: 1px solid var(--rule);
}
li strong {
  width: 48px;
}
.host {
  flex: 1;
  min-width: 0;
  overflow-wrap: anywhere;
}
.host .muted {
  display: block;
  font-size: var(--fs-xs);
}
form {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  justify-items: start;
  gap: var(--sp-4);
  overflow-wrap: anywhere;
}
.field {
  width: 100%;
}
@media (max-width: 620px) {
  li { flex-wrap: wrap; }
  .actions { width: 100%; justify-content: flex-end; }
  .disclosure span { width: 100%; }
}
</style>
