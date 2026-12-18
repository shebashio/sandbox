<script setup lang="ts">
import { computed } from 'vue'
import { useMe } from '../composables/useMe'
import { usePolicies } from '../composables/usePolicies'
import { useStats } from '../composables/useStats'
import { bytes, percent } from '../lib/format'
import Icon from './Icon.vue'
import LiveDot from './LiveDot.vue'

defineProps<{ menuOpen: boolean }>()
const emit = defineEmits<{ toggleMenu: [] }>()

const { summary, status, loaded } = useStats()
const { policies, defaultPolicy, loaded: policiesLoaded } = usePolicies()
const { me, noTenant } = useMe()

const policyText = computed(() => {
  if (!policiesLoaded.value) return '—'
  const custom = policies.value.filter((p) => !p.builtin).length
  const d = defaultPolicy.value?.name
  return `${d ? `default ${d}` : 'no default'} · ${custom} custom`
})
const facts = computed(() => [
  {
    k: 'Sandboxes',
    v: loaded.value ? `${summary.value.running} running / ${summary.value.total}` : '—',
  },
  { k: 'CPU', v: summary.value.avgCpu === null ? '—' : `${percent(summary.value.avgCpu)} avg` },
  {
    k: 'Memory',
    v: summary.value.reporting ? `${bytes(summary.value.memUsed)} / ${bytes(summary.value.memTotal)}` : '—',
  },
  { k: 'Policy', v: policyText.value },
  { k: 'Version', v: me.value?.version ?? '—' },
])
</script>

<template>
  <header class="topbar">
    <button
      type="button"
      class="icon-btn menu"
      :aria-expanded="menuOpen"
      aria-controls="sidebar"
      aria-label="Toggle navigation"
      @click="emit('toggleMenu')"
    >
      <Icon name="menu" :size="18" />
    </button>
    <dl class="facts" aria-label="Summary">
      <div v-for="f in facts" :key="f.k" class="fact">
        <dt>{{ f.k }}</dt>
        <dd class="num">{{ f.v }}</dd>
      </div>
    </dl>
    <!-- No tenant (hosted admin): there is no stream to be live. -->
    <LiveDot v-if="!noTenant" :status="status" class="live" />
  </header>
</template>

<style scoped>
.topbar {
  position: sticky;
  top: 0;
  z-index: 30;
  display: flex;
  align-items: center;
  gap: var(--sp-4);
  height: var(--topbar-h);
  padding: 0 var(--sp-6);
  background: rgba(0, 0, 0, 0.85);
  backdrop-filter: blur(8px);
  border-bottom: 1px solid var(--rule);
}
.menu {
  display: none;
}
.facts {
  display: flex;
  align-items: center;
  gap: var(--sp-6);
  margin: 0;
  min-width: 0;
  overflow: hidden;
}
.fact {
  display: flex;
  align-items: baseline;
  gap: 8px;
  white-space: nowrap;
}
dt {
  color: var(--muted);
  font-size: var(--fs-xs);
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
}
dd {
  margin: 0;
  color: var(--text);
  font-size: var(--fs-sm);
}
.live {
  margin-left: auto;
  flex: none;
}
@media (max-width: 1200px) {
  .fact:nth-child(4),
  .fact:nth-child(5) {
    display: none;
  }
}
@media (max-width: 900px) {
  .topbar {
    padding: 0 var(--sp-4);
  }
  .menu {
    display: inline-flex;
  }
  .fact:nth-child(3) {
    display: none;
  }
}
@media (max-width: 560px) {
  .fact:nth-child(2) {
    display: none;
  }
}
</style>
