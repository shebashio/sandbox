<script setup lang="ts">
import { ref, watch } from 'vue'
import { RouterView, useRoute } from 'vue-router'
import { sessionEnded } from './api/session'
import AppSidebar from './components/AppSidebar.vue'
import ConfirmDialog from './components/ConfirmDialog.vue'
import NoTenant from './components/NoTenant.vue'
import SessionEnded from './components/SessionEnded.vue'
import SuspendedBanner from './components/SuspendedBanner.vue'
import Toasts from './components/Toasts.vue'
import TopBar from './components/TopBar.vue'
import { useMe } from './composables/useMe'

const { noTenant } = useMe()
const menuOpen = ref(false)
const route = useRoute()
watch(
  () => route.fullPath,
  () => (menuOpen.value = false),
)
</script>

<template>
  <SessionEnded v-if="sessionEnded" />
  <div v-else class="shell">
    <a href="#main" class="skip">Skip to content</a>
    <AppSidebar :open="menuOpen" @navigate="menuOpen = false" />
    <div v-if="menuOpen" class="scrim" aria-hidden="true" @click="menuOpen = false" />
    <div class="frame">
      <TopBar :menu-open="menuOpen" @toggle-menu="menuOpen = !menuOpen" />
      <SuspendedBanner />
      <main id="main" class="main" tabindex="-1">
        <RouterView v-slot="{ Component, route: current }">
          <!-- An admin without a tenant: tenant pages would only answer 403. -->
          <NoTenant v-if="noTenant && current.meta.tenant" />
          <component :is="Component" v-else />
        </RouterView>
      </main>
    </div>
    <ConfirmDialog />
    <Toasts />
  </div>
</template>

<style scoped>
.shell {
  min-height: 100vh;
}
.frame {
  display: flex;
  flex-direction: column;
  height: 100vh;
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
