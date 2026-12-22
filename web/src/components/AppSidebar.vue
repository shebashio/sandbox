<script setup lang="ts">
import { inject } from 'vue'
import { clusterDirectory } from '../composables/useClusters'
import { remote } from '../api/target'
import { RouterLink, useRoute } from 'vue-router'
import { useMe } from '../composables/useMe'
import Icon from './Icon.vue'
import { clusterView, useNavigation, type NavItem } from '../composables/useNavigation'

defineProps<{ open: boolean }>()
const emit = defineEmits<{ navigate: [] }>()
const { me, mode, standalone } = useMe()
const route = useRoute()
const nav = useNavigation()
const directory = inject(clusterDirectory, null)

// A section stays lit on its detail pages (/policies/x, /sandboxes/x).
const isActive = (n: NavItem) =>
  n.view ? route.name === 'kubernetes' && clusterView(route.query.view) === n.view :
  route.path === n.to || (n.to !== '/' && route.path.startsWith(`${n.to}/`)) || (!!n.also && route.path.startsWith(n.also))
function destination(n: NavItem) {
  if (!n.view && n.to !== '/network') return n.to
  const list = directory?.clusters.value
  const cluster = route.query.cluster === undefined && standalone.value && list?.length === 1
    ? list[0]!.name : route.query.cluster
  if (n.to === '/network') return { path: n.to, query: { cluster } }
  return { path: n.to, query: { cluster, view: n.view === 'workspace' ? undefined : n.view } }
}
</script>

<template>
  <aside id="sidebar" class="sidebar" :class="{ open }" aria-label="Main">
    <div class="brand">
      <RouterLink to="/" class="brand-link" aria-current-value="false" aria-label="SBX · SHE BASH Sandbox home" @click="emit('navigate')">
        <img src="/sbx.svg" alt="SBX" class="logo" width="120" height="36" />
      </RouterLink>
    </div>
    <nav>
      <ul>
        <li v-for="n in nav" :key="n.view ?? n.to">
          <div v-if="n.group" class="group">{{ n.group }}</div>
          <RouterLink
            :to="destination(n)"
            class="nav-link"
            :class="{ active: isActive(n) }"
            active-class=""
            exact-active-class=""
            :aria-current="isActive(n) ? 'page' : undefined"
            @click="emit('navigate')"
          >
            <Icon :name="n.icon" :size="17" />
            <span>{{ n.label }}</span>
          </RouterLink>
        </li>
      </ul>
    </nav>
    <div class="foot">
      <span class="pill">{{ standalone ? 'Kubernetes' : remote ? 'Remote' : mode === 'hosted' ? 'Hosted' : 'Local' }}</span>
      <span v-if="remote" class="who ellipsis" :title="remote.name">{{ remote.name }}</span>
      <span v-else-if="me?.email" class="who ellipsis" :title="me.email">{{ me.email }}</span>
      <span v-else class="who muted">sbx {{ me?.version || 'web' }}</span>
    </div>
  </aside>
</template>

<style scoped>
.sidebar {
  position: fixed;
  inset: 0 auto 0 0;
  z-index: 40;
  display: flex;
  flex-direction: column;
  width: var(--sidebar-w);
  background: #11151a;
  border-right: 1px solid var(--rule);
}
.brand {
  display: flex;
  align-items: center;
  height: var(--topbar-h);
  padding: 0 20px;
  border-bottom: 1px solid var(--rule);
}
.brand-link {
  display: flex;
  align-items: center;
  gap: 12px;
  text-decoration: none;
}
.logo {
  display: block;
  width: auto;
}
.group {
  color: var(--muted);
  font-size: var(--fs-xs);
  margin: 16px 12px 7px;
}
li:first-child .group { margin-top: 0; }
nav {
  flex: 1;
  padding: 18px 12px;
  overflow-y: auto;
}
ul {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: 2px;
}
.nav-link {
  position: relative;
  display: flex;
  align-items: center;
  gap: 12px;
  height: 39px;
  padding: 0 12px;
  border-radius: var(--radius);
  color: var(--muted);
  font-weight: 600;
  font-size: var(--fs-md);
  text-decoration: none;
}
.nav-link:hover {
  color: var(--text);
  background: var(--hover);
}
.nav-link.active {
  color: var(--green);
  background: #203326;
}
.nav-link.active::before {
  content: '';
  position: absolute;
  left: -12px;
  top: 8px;
  bottom: 8px;
  width: 2px;
  border-radius: 2px;
  background: var(--green);
}
.foot {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 14px 20px;
  border-top: 1px solid var(--rule);
  font-size: var(--fs-xs);
}
.who {
  min-width: 0;
}
@media (max-width: 900px) {
  .sidebar {
    visibility: hidden;
    transform: translateX(-100%);
    transition: transform 200ms var(--ease);
    box-shadow: var(--shadow);
  }
  .sidebar.open {
    visibility: visible;
    transform: none;
  }
}
</style>
