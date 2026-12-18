<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { rpc } from '../../api/client'
import { num, unixSeconds } from '../../api/proto'
import type { Sandbox, UsePolicyResponse } from '../../api/types'
import Icon from '../../components/Icon.vue'
import { useAction } from '../../composables/useAction'
import { confirm } from '../../composables/useConfirm'
import { usePolicies } from '../../composables/usePolicies'
import { absolute, span } from '../../lib/format'

const props = defineProps<{ sandbox: Sandbox }>()
const { policies, defaultPolicy, refresh } = usePolicies()
const { run, isBusy } = useAction()

const target = computed(() => props.sandbox.id || props.sandbox.name || '')
const stopped = computed(() => props.sandbox.state === 'STATE_STOPPED' || props.sandbox.state === 'STATE_CREATED' || props.sandbox.state === 'STATE_ERROR')

// Policy
const policy = ref(props.sandbox.policy ?? '')
watch(() => props.sandbox.policy, (p) => (policy.value = p ?? ''))
async function swapPolicy() {
  if (!policy.value || policy.value === props.sandbox.policy) return
  const r = await run('policy', () => rpc<UsePolicyResponse>('Policies', 'UsePolicy', { name: policy.value, sandbox: target.value }), (resp) =>
    `${props.sandbox.name} now uses ${policy.value}${resp.previous ? ` (was ${resp.previous})` : ''}`,
  )
  if (r.ok) void refresh()
}

// Idle stop
type IdleMode = 'default' | 'off' | 'custom'
const initialMode = (): IdleMode => (!props.sandbox.idleStop ? 'default' : props.sandbox.idleStop === 'off' ? 'off' : 'custom')
const idleMode = ref<IdleMode>(initialMode())
const idleValue = ref(props.sandbox.idleStop && props.sandbox.idleStop !== 'off' ? props.sandbox.idleStop : '30m')
watch(() => props.sandbox.idleStop, () => {
  idleMode.value = initialMode()
  if (props.sandbox.idleStop && props.sandbox.idleStop !== 'off') idleValue.value = props.sandbox.idleStop
})
const IDLE_RE = /^(\d+[smhd])+$/
const idleError = computed(() => (idleMode.value === 'custom' && !IDLE_RE.test(idleValue.value.trim()) ? 'A duration such as 90s, 30m, 2h, 1h30m or 1d.' : null))
const idleInForce = computed(() => num(props.sandbox.idleStopSecs))
const idleAt = computed(() => unixSeconds(props.sandbox.idleStopAtUnix))
async function saveIdle() {
  if (idleError.value) return
  const value = idleMode.value === 'custom' ? idleValue.value.trim() : idleMode.value
  await run('idle', () => rpc<Sandbox>('Sandboxes', 'SetIdleStop', { sandbox: target.value, idleStop: value }), `Idle auto-stop set to ${value}`)
}

// Upgrade
async function upgrade() {
  const ok = await confirm({
    title: `Upgrade ${props.sandbox.name}?`,
    message: 'Rebuilds the root disk from the image it was made from, with the current guest init. The state disk (/root, /home, Docker data), settings, ports, policy and secrets are kept. Anything else changed on the root disk is lost.',
    confirmLabel: 'Upgrade',
    danger: true,
  })
  if (!ok) return
  await run('upgrade', () => rpc<Sandbox>('Sandboxes', 'Upgrade', { sandbox: target.value }), `Upgraded ${props.sandbox.name}`)
}
</script>

<template>
  <div class="settings">
    <section class="card card-pad row" aria-labelledby="set-policy">
      <div class="about">
        <h2 id="set-policy">Egress policy</h2>
        <p class="muted">Which named policy this sandbox's network follows. Applies to its next DNS lookup and connection.</p>
      </div>
      <form class="ctl" @submit.prevent="swapPolicy">
        <label class="sr-only" for="set-policy-sel">Policy</label>
        <select id="set-policy-sel" v-model="policy" class="select">
          <option value="" disabled>Default{{ defaultPolicy?.name ? ` (${defaultPolicy.name})` : '' }}</option>
          <option v-for="p in policies" :key="p.name" :value="p.name">{{ p.name }}{{ p.builtin ? ' · built-in' : '' }}</option>
        </select>
        <button type="submit" class="btn btn-primary" :disabled="!policy || policy === sandbox.policy || isBusy('policy')">Use policy</button>
      </form>
    </section>

    <section class="card card-pad row" aria-labelledby="set-idle">
      <div class="about">
        <h2 id="set-idle">Idle auto-stop</h2>
        <p class="muted">
          Save and stop the sandbox after this long with no session open.
          In force now: <strong class="text">{{ idleInForce ? span(idleInForce) : 'never' }}</strong>
          <template v-if="idleAt"> · stops at {{ absolute(idleAt) }} if still idle</template>.
        </p>
      </div>
      <form class="ctl col" @submit.prevent="saveIdle">
        <div class="segmented" role="radiogroup" aria-label="Idle auto-stop">
          <button type="button" role="radio" :aria-checked="idleMode === 'default'" @click="idleMode = 'default'">Daemon default</button>
          <button type="button" role="radio" :aria-checked="idleMode === 'custom'" @click="idleMode = 'custom'">After</button>
          <button type="button" role="radio" :aria-checked="idleMode === 'off'" @click="idleMode = 'off'">Never</button>
        </div>
        <div class="inline">
          <label class="sr-only" for="idle-val">Idle period</label>
          <input v-if="idleMode === 'custom'" id="idle-val" v-model="idleValue" class="input mono short" placeholder="30m" :aria-invalid="!!idleError" />
          <button type="submit" class="btn btn-primary" :disabled="!!idleError || isBusy('idle')">Save</button>
        </div>
        <span v-if="idleError" class="error">{{ idleError }}</span>
      </form>
    </section>

    <section class="card card-pad row" aria-labelledby="set-up">
      <div class="about">
        <h2 id="set-up">Upgrade</h2>
        <p class="muted">
          Rebuild the root disk with the current guest init (for new features such as the command monitor).
          <strong v-if="!stopped" class="warn">Stop the sandbox first.</strong>
        </p>
      </div>
      <div class="ctl">
        <button type="button" class="btn" :disabled="!stopped || isBusy('upgrade')" @click="upgrade">
          <Icon name="upgrade" :size="14" /> {{ isBusy('upgrade') ? 'Upgrading…' : 'Upgrade' }}
        </button>
      </div>
    </section>
  </div>
</template>

<style scoped>
.settings {
  display: flex;
  flex-direction: column;
  gap: var(--sp-4);
  max-width: 980px;
}
.row {
  display: flex;
  justify-content: space-between;
  gap: var(--sp-6);
  flex-wrap: wrap;
}
.about {
  flex: 1 1 320px;
}
.about h2 {
  margin-bottom: 6px;
}
.about p {
  font-size: var(--fs-sm);
}
.ctl {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
}
.ctl.col {
  flex-direction: column;
  align-items: flex-end;
}
.ctl .select {
  min-width: 200px;
}
.inline {
  display: flex;
  gap: var(--sp-2);
}
.short {
  width: 110px;
}
.text {
  color: var(--text);
}
.warn {
  color: var(--amber);
}
.error {
  color: var(--red);
  font-size: var(--fs-xs);
}
</style>
