<script setup lang="ts">
import { computed } from 'vue'
import { useMe } from '../composables/useMe'
import { usePolicies } from '../composables/usePolicies'
import { useStats } from '../composables/useStats'
import { useRoute } from 'vue-router'
import Icon from './Icon.vue'
import HostSwitcher from './HostSwitcher.vue'
import LiveDot from './LiveDot.vue'

defineProps<{ menuOpen: boolean }>()
const emit = defineEmits<{ toggleMenu: []; commands: [] }>()

const { status } = useStats()
const { defaultPolicy, loaded: policiesLoaded } = usePolicies()
const { noTenant, mode, me } = useMe()

const policyText = computed(() => {
  if (!policiesLoaded.value) return '—'
  const d = defaultPolicy.value?.name
  return d ? `Default policy · ${d}` : 'Set default policy'
})
const route = useRoute()
const shortcut = /mac/i.test(navigator.platform) ? '⌘ K' : 'Ctrl K'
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
    <RouterLink v-if="route.name === 'kubernetes'" class="home" to="/">
      Sandboxes
    </RouterLink>
    <HostSwitcher v-else-if="me?.mode === 'local'" />
    <RouterLink v-else class="home" to="/">{{ mode === 'hosted' ? 'Hosted' : 'Local' }} workspace</RouterLink>
    <Icon name="chevron" :size="14" />
    <span class="ellipsis">{{ route.params.name || route.meta.title }}</span>
    <div class="context">
      <RouterLink v-if="!noTenant && route.name !== 'kubernetes'" class="policy" to="/policies">
        <Icon name="policies" :size="16" /> {{ policyText }}
      </RouterLink>
      <button class="btn commands" aria-label="Open command palette" aria-keyshortcuts="Meta+k Control+k" @click="emit('commands')">
        <Icon name="search" /><span>Commands</span><kbd>{{ shortcut }}</kbd>
      </button>
      <LiveDot v-if="!noTenant && route.name !== 'kubernetes'" :status="status" accent />
      <span v-else-if="noTenant">{{ mode }}</span>
    </div>
  </header>
</template>
<style scoped>
.topbar, .context, .policy { display:flex; align-items:center; gap:12px }
.topbar {
  padding: 0 var(--sp-6);
  min-height: var(--topbar-h);
  border-bottom: 1px solid var(--rule);
}
a { color: var(--muted); text-decoration:none }
a:hover { color:var(--text) }
.context { margin-left:auto; gap:22px; flex:none }
.policy { max-width:30vw; overflow:hidden; white-space:nowrap; font-size:var(--fs-sm); gap:7px; padding-right:22px; border-right:1px solid var(--rule) }
.menu { display:none }
.commands { color:var(--text-2); font-weight:400; gap:9px }
@media(max-width:1100px) { .policy { display:none } }
@media(max-width:640px) {
  .commands span, .commands kbd, .home, .home + svg { display:none }
  .commands { padding:0 8px }
  .context { gap:10px }
}
@media(max-width:900px) {
  .topbar { padding:0 16px; gap:6px }
  .menu { display:inline-flex }
  .policy { display:none }
}
</style>
