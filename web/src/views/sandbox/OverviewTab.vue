<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink } from 'vue-router'
import { num, unixSeconds } from '../../api/proto'
import type { Sandbox } from '../../api/types'
import FieldList from '../../components/FieldList.vue'
import RelTime from '../../components/RelTime.vue'
import Sparkline from '../../components/Sparkline.vue'
import type { FieldRow } from '../../components/types'
import type { ClusterDetail } from '../../composables/useClusterDetail'
import { providerNotice, saveLabel, upgradeNotice } from '../../composables/useClusterWorkspace'
import { clusterSandboxLocation } from '../../composables/useNavigation'
import { useSandboxPolicy, ruleHost } from '../../composables/useSandboxPolicy'
import { useStats } from '../../composables/useStats'
import { absolute, bytes, mib, percent, span } from '../../lib/format'
import { portLabel } from '../../lib/ports'

const props = defineProps<{ sandbox: Sandbox; cluster?: ClusterDetail }>()
const stats = props.cluster ? undefined : useStats()

const u = computed(() => stats?.usage.value.get(props.sandbox.id ?? ''))
const cpuHistory = computed(() => stats?.history.value.get(props.sandbox.id ?? '') ?? [])
const memPct = computed(() => (u.value && u.value.memTotal ? (u.value.memUsed / u.value.memTotal) * 100 : 0))

const { policy, rules, error: policyError, allowCount, denyCount, ownCount, refresh } =
  useSandboxPolicy(() => props.sandbox, () => props.cluster)

const identity = computed<FieldRow[]>(() => {
  const s = props.sandbox
  return [
    { label: 'ID', value: s.id ?? '', mono: true },
    { label: 'Template', value: s.template ?? '' },
    ...(props.cluster ? [
      { label: 'Cluster', value: props.cluster.name },
      { label: 'Access', value: props.cluster.operator ? 'Operator' : 'Viewer' },
    ] : [
      { label: 'Image', value: s.image ?? '', mono: true, title: s.image ?? '' },
      { label: 'Driver', value: s.driver ?? '' },
      { label: 'Command monitor', value: s.monitor || 'not connected' },
    ]),
  ]
})
const workspace = computed<FieldRow[]>(() => {
  const s = props.sandbox
  const rows: FieldRow[] = [
    { label: 'Workspace', value: s.workspace ?? '', mono: true },
    { label: 'Mode', value: props.cluster ? 'Encrypted volume' : s.gitClone ? 'cloned into the sandbox (git fetch to bring work back)' : 'mounted live' },
  ]
  if (props.cluster) {
    const save = saveLabel(props.cluster.box)
    if (save) rows.push({ label: 'Save mode', value: save })
  }
  for (const m of s.mounts ?? []) {
    rows.push({
      label: 'Extra mount',
      value: `${m.hostPath ?? ''}${m.target && m.target !== m.hostPath ? ` → ${m.target}` : ''}${m.readOnly ? ' (read-only)' : ''}`,
      mono: true,
    })
  }
  return rows
})
const resources = computed<FieldRow[]>(() => {
  const s = props.sandbox
  const stopAt = unixSeconds(s.idleStopAtUnix)
  const idle = num(s.idleStopSecs)
  return [
    { label: 'CPUs', value: s.cpus ? String(s.cpus) : 'default' },
    { label: 'Memory', value: mib(num(s.memoryMib)) },
    {
      label: 'Idle auto-stop',
      value: `${s.idleStop ? s.idleStop : 'daemon default'}${idle ? ` · ${span(idle)} in force` : ' · never'}`,
    },
    ...(stopAt ? [{ label: 'Stops if idle', value: absolute(stopAt) }] : []),
  ]
})
</script>

<template>
  <div class="overview">
    <section v-if="!cluster && sandbox.state === 'STATE_RUNNING'" class="card card-pad live" aria-labelledby="ov-usage">
      <h2 id="ov-usage" class="section-title">Live usage</h2>
      <div class="meters">
        <div class="meter">
          <span class="k">CPU</span>
          <span class="v num">{{ percent(u?.cpuPct) }}</span>
          <Sparkline :values="cpuHistory" :width="260" :height="44" label="CPU over the last minute" />
        </div>
        <div class="meter">
          <span class="k">Memory</span>
          <span class="v num">{{ u ? bytes(u.memUsed) : '—' }}<span v-if="u" class="muted"> of {{ bytes(u.memTotal) }}</span></span>
          <div class="bar" role="meter" :aria-valuenow="Math.round(memPct)" aria-valuemin="0" aria-valuemax="100" aria-label="Memory in use">
            <span :style="{ width: `${memPct}%` }" />
          </div>
        </div>
        <div class="meter">
          <span class="k">Created</span>
          <span class="v"><RelTime :at="unixSeconds(sandbox.createdAtUnix)" /></span>
        </div>
      </div>
      <p v-if="!u" class="muted note">Usage appears while the sandbox runs and its guest reports it.</p>
    </section>
    <div v-else class="live muted">
      Created <RelTime :at="unixSeconds(sandbox.createdAtUnix)" />
      <span v-if="!cluster && (sandbox.state === 'STATE_STOPPED' || sandbox.state === 'STATE_CREATED')"> · Start the sandbox to see live usage.</span>
    </div>

    <section class="card card-pad" aria-labelledby="ov-id">
      <h2 id="ov-id" class="section-title">Sandbox</h2>
      <FieldList :rows="identity" />
    </section>

    <section class="card card-pad" aria-labelledby="ov-ws">
      <h2 id="ov-ws" class="section-title">Workspace</h2>
      <FieldList :rows="workspace" />
    </section>

    <section v-if="!cluster" class="card card-pad" aria-labelledby="ov-res">
      <h2 id="ov-res" class="section-title">Resources</h2>
      <FieldList :rows="resources" />
    </section>

    <section v-if="!cluster" class="card card-pad" aria-labelledby="ov-ports">
      <h2 id="ov-ports" class="section-title">Ports</h2>
      <ul v-if="sandbox.ports?.length" class="plain">
        <li v-for="(p, i) in sandbox.ports" :key="i" class="mono">
          {{ portLabel(p) }} <span class="muted">· {{ p.state || 'inactive' }}</span>
          <span v-if="p.error" class="danger-text"> · {{ p.error }}</span>
        </li>
      </ul>
      <p v-else class="muted">No ports published.</p>
    </section>

    <section class="card card-pad policy" aria-labelledby="ov-policy">
      <div class="policy-head">
        <h2 id="ov-policy" class="section-title">Effective egress policy</h2>
        <RouterLink v-if="cluster && sandbox.id && cluster.box.id === sandbox.id"
          :to="{ ...clusterSandboxLocation(cluster.name, sandbox.id, 'network'), hash: '#network-rules' }">
          {{ cluster.operator ? 'Manage rules' : 'View rules' }}
        </RouterLink>
        <RouterLink v-else-if="!cluster && policy?.name" :to="`/policies/${encodeURIComponent(policy.name)}`" class="muted">Open policy</RouterLink>
      </div>
      <p v-if="policyError" class="danger-text" role="alert">
        {{ policyError }} <button type="button" class="btn btn-sm" @click="refresh">Retry</button>
      </p>
      <template v-else-if="policy">
        <p class="summary">
          <strong>{{ policy.name || 'none' }}</strong>
          <span class="muted">
            {{ cluster ? 'base policy' : sandbox.policy ? 'given to this sandbox' : 'the default' }} · {{ allowCount }} allow · {{ denyCount }} deny
            <template v-if="ownCount"> · {{ ownCount }} {{ cluster ? (ownCount === 1 ? 'override' : 'overrides') : 'of its own' }}</template>
          </span>
        </p>
        <p v-if="!policy.name" class="muted">No policy is chosen yet: this sandbox has no network until a default is set.</p>
        <ul class="rules">
          <li v-for="r in rules.slice(0, 12)" :key="r.id">
            <span class="decision" :class="{ deny: r.decision === 'DECISION_DENY' }">{{ r.decision === 'DECISION_DENY' ? 'deny' : 'allow' }}</span>
            <span class="mono" :title="r.resource">{{ cluster ? ruleHost(r) + ':443' : r.resource }}</span>
            <span v-if="r.sandboxId" class="pill">{{ cluster ? 'override' : 'own' }}</span>
          </li>
        </ul>
        <p v-if="rules.length > 12" class="muted more">and {{ rules.length - 12 }} more</p>
        <template v-if="cluster">
          <p v-if="policy.name === 'agent-https'" class="note">
            <strong v-if="!allowCount">All provider hosts are blocked.</strong> {{ providerNotice }}
          </p>
          <p v-else-if="allowCount" class="note">HTTPS on port 443 is limited to the hosts you allow.</p>
          <p v-else class="note">{{ cluster.agent ? 'Agents are offline.' : 'This sandbox is offline.' }} Operators can allow individual HTTPS hosts in Network.</p>
        </template>
      </template>
      <div v-else class="skeleton" style="width: 60%" />
      <p v-if="cluster?.box.saveMode === 'ram'" class="note">{{ upgradeNotice(cluster.box) }}</p>
    </section>
  </div>
</template>

<style scoped>
.overview {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: var(--sp-4);
  padding-bottom: var(--sp-5);
}
.card h2 {
  margin-bottom: var(--sp-4);
}
.live,
.policy {
  grid-column: span 2;
}
.meters {
  display: grid;
  grid-template-columns: minmax(0, 1.3fr) minmax(0, 1fr) minmax(0, 0.7fr);
  gap: var(--sp-6);
}
.meter {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.k {
  color: var(--muted);
  font-size: var(--fs-xs);
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}
.v {
  font-family: var(--font-head);
  font-size: var(--fs-xl);
  font-weight: 400;
}
.v .muted {
  font-size: var(--fs-md);
}
.bar {
  height: 6px;
  margin-top: 14px;
  border-radius: 3px;
  background: var(--card);
  overflow: hidden;
}
.bar span {
  display: block;
  height: 100%;
  background: var(--grey);
  transition: width 400ms var(--ease);
}
.note {
  margin-top: var(--sp-4);
  font-size: var(--fs-sm);
}
.plain {
  margin: 0;
  padding: 0;
  list-style: none;
  display: flex;
  flex-direction: column;
  gap: 6px;
  font-size: var(--fs-sm);
}
.policy-head {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
}
.policy-head a {
  font-size: var(--fs-sm);
}
.summary {
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  align-items: baseline;
  margin-bottom: var(--sp-3);
}
.rules {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 6px var(--sp-5);
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: var(--fs-sm);
}
.rules li {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}
.rules .mono {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.decision {
  width: 38px;
  flex: none;
  color: var(--muted);
  font-size: var(--fs-xs);
  font-weight: 600;
  text-transform: uppercase;
}
.decision.deny {
  color: var(--red);
}
.more {
  margin-top: var(--sp-2);
  font-size: var(--fs-sm);
}
@media (max-width: 900px) {
  .overview {
    grid-template-columns: minmax(0, 1fr);
  }
  .live,
  .policy {
    grid-column: auto;
  }
  .meters {
    grid-template-columns: minmax(0, 1fr);
  }
}
</style>
