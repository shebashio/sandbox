<script setup lang="ts">
import { unavailable } from './api/target'
import { computed, onMounted, onUnmounted, provide, ref, watch } from 'vue'
import { RouterView, useRoute } from 'vue-router'
import { sessionEnded } from './api/session'
import { creation, lastCreation, markSeen, restoreCreation, stopTracking } from './composables/useSandboxCreation'
import CreationProgress from './components/CreationProgress.vue'
import Icon from './components/Icon.vue'
import { clusterView, clusterViews } from './composables/useNavigation'
import AppSidebar from './components/AppSidebar.vue'
import CommandPalette from './components/CommandPalette.vue'
import NotFoundView from './views/NotFoundView.vue'
import ConfirmDialog from './components/ConfirmDialog.vue'
import NoTenant from './components/NoTenant.vue'
import SessionEnded from './components/SessionEnded.vue'
import SuspendedBanner from './components/SuspendedBanner.vue'
import Toasts from './components/Toasts.vue'
import TopBar from './components/TopBar.vue'
import { refreshMe, useMe } from './composables/useMe'
import { clusterDirectory, useClusters } from './composables/useClusters'

const directory = useClusters()
provide(clusterDirectory, directory)
const palette = ref<InstanceType<typeof CommandPalette>>()
const { noTenant, hosted, me, tenantReady, suspended, standalone, error } = useMe()
watch(
  () => {
    const user = me.value
    if (sessionEnded.value || !tenantReady.value || suspended.value || !user?.mode) return
    return JSON.stringify([user.mode, user.tenant, user.email])
  },
  (scope, _, cleanup) => {
    if (!scope) return
    void restoreCreation()
    cleanup(stopTracking)
  },
  { immediate: true },
)
function acknowledge() {
  if (!document.hidden) markSeen(lastCreation.value?.jobId)
}
watch(lastCreation, acknowledge, { flush: 'post' })
onMounted(() => document.addEventListener('visibilitychange', acknowledge))
onUnmounted(() => document.removeEventListener('visibilitychange', acknowledge))
const menuOpen = ref(false)
const route = useRoute()
const cluster = computed(() => {
  const list = directory.clusters.value
  if (route.query.cluster !== undefined) return list?.find(c => c.name === route.query.cluster)
  if (route.name !== 'kubernetes') return list?.length === 1 ? list[0] : undefined
  return route.query.sandbox === undefined ? list?.[0] : undefined
})
const closeMenu = () => { menuOpen.value = false }
onMounted(() => window.addEventListener('resize', closeMenu))
onUnmounted(() => window.removeEventListener('resize', closeMenu))
watch(menuOpen, (open) => {
  const target = open ? document.querySelector<HTMLElement>('#sidebar .active') ?? document.querySelector<HTMLElement>('#sidebar nav a')
    : document.querySelector<HTMLElement>('[aria-controls="sidebar"]')
  target?.focus()
}, { flush: 'post' })
watch(
  () => route.fullPath,
  () => (menuOpen.value = false),
)
</script>

<template>
  <SessionEnded v-if="sessionEnded" />
  <main v-else-if="!me?.mode" class="main">
    <p v-if="error" role="alert">{{ error }} <button class="btn" @click="refreshMe">Retry</button></p>
    <p v-else role="status">Checking session…</p>
  </main>
  <div v-else class="shell" @keydown.esc="menuOpen = false">
    <a href="#main" class="skip">Skip to content</a>
    <AppSidebar :open="menuOpen" @navigate="menuOpen = false" />
    <div v-if="menuOpen" class="scrim" aria-hidden="true" @click="menuOpen = false" />
    <div class="frame" :class="{ standalone }" :inert="menuOpen">
      <header v-if="standalone" class="portal">
        <button type="button" class="icon-btn menu" :aria-expanded="menuOpen" aria-controls="sidebar"
          aria-label="Toggle navigation" @click="menuOpen = !menuOpen"><Icon name="menu" :size="18" /></button>
        <RouterLink to="/" class="ellipsis">{{ cluster?.name ?? 'Workspace' }}</RouterLink>
        <Icon name="chevron" :size="14" />
        <span class="ellipsis">{{ route.name === 'kubernetes' ? clusterViews[clusterView(route.query.view)].label : route.meta.title }}</span>
        <span v-if="cluster && !directory.failure.value" class="pill">{{ cluster.role === 'operator' ? 'Operator' : 'Viewer' }}</span>
      </header>
      <TopBar v-else @commands="palette?.show()" :menu-open="menuOpen" @toggle-menu="menuOpen = !menuOpen" />
      <SuspendedBanner />
      <div v-if="!standalone && (creation?.background || lastCreation)" class="creation">
        <CreationProgress v-if="creation" compact />
        <template v-else-if="lastCreation">
          <span v-if="lastCreation.error" role="alert" class="danger-text">{{ lastCreation.error }}</span>
          <span v-else role="status">{{ lastCreation.message }}</span>
          <RouterLink v-if="lastCreation.sandbox"
            :to="{ name: 'sandbox', params: { name: lastCreation.sandbox.id } }" @click="lastCreation = null">
            Open {{ lastCreation.sandbox.name || lastCreation.sandbox.id }}
          </RouterLink>
          <button type="button" class="btn btn-sm" @click="lastCreation = null">Dismiss</button>
        </template>
      </div>
      <main id="main" class="main" tabindex="-1">
        <RouterView v-slot="{ Component, route: current }">
          <!-- An admin without a tenant: tenant pages would only answer 403. -->
          <NoTenant v-if="noTenant && current.meta.tenant" />
          <NotFoundView v-else-if="standalone && !['sandboxes', 'sandbox', 'network', 'kubernetes'].includes(String(current.name))" />
          <NotFoundView v-else-if="unavailable(current.matched[0]?.path ?? '') || (current.meta.local && hosted) || (current.name === 'hosts' && me?.mode !== 'local')" />
          <component :is="Component" v-else :key="JSON.stringify([me.mode, me.tenant, me.email, standalone])" />
        </RouterView>
      </main>
    </div>
    <CommandPalette v-if="!standalone" ref="palette" />
    <ConfirmDialog />
    <Toasts />
  </div>
</template>

<style scoped>
.creation { display:flex; flex-wrap:wrap; align-items:center; gap:12px; border-bottom:1px solid var(--rule); padding:10px var(--sp-5); background:var(--panel); overflow-wrap:anywhere }
.creation button { margin-left:auto }
.creation [role=alert] { overflow:auto; max-height:6em }
.shell {
  min-height: 100vh;
}
.frame {
  display: flex;
  flex-direction: column;
  height: 100dvh;
  margin-left: var(--sidebar-w);
}
.main {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
  overflow: auto;
  padding: var(--sp-6) var(--sp-6) var(--sp-6);
}
.portal .menu { display:none }
.portal .pill { margin-left:auto }
@media (max-width:900px) { .portal .menu { display:inline-flex } }
.portal { display:flex; align-items:center; gap:12px; min-height:var(--topbar-h); padding:0 var(--sp-5); border-bottom:1px solid var(--rule); font-size:var(--fs-sm) }
.portal a { font-weight:600; text-decoration:none }
.standalone .main { width:100%; max-width:1480px; margin-inline:auto }
.main:focus-visible {
  box-shadow: none;
}
.skip {
  position: absolute;
  left: -999px;
  top: 8px;
  z-index: 200;
  padding: 8px 12px;
  background: var(--white);
  color: var(--black);
  border-radius: var(--radius);
}
.skip:focus {
  left: 8px;
}
.scrim {
  position: fixed;
  inset: 0;
  z-index: 35;
  background: rgba(0, 0, 0, 0.6);
}
@media (max-width: 900px) {
  .frame {
    margin-left: 0;
  }
  .main {
    padding: var(--sp-5) var(--sp-4);
  }
}
</style>
