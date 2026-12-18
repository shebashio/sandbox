<script setup lang="ts">
import { computed } from 'vue'
import { RouterLink, useRoute } from 'vue-router'
import { useMe } from '../composables/useMe'
import Icon from './Icon.vue'
import type { IconName } from './icons'

defineProps<{ open: boolean }>()
const emit = defineEmits<{ navigate: [] }>()
const { me, mode, admin } = useMe()
const route = useRoute()
interface NavItem {
  to: string
  label: string
  icon: IconName
  also?: string
}
const NAV: readonly NavItem[] = [
  { to: '/', label: 'Sandboxes', icon: 'sandboxes', also: '/sandboxes/' },
  { to: '/network', label: 'Network', icon: 'network' },
  { to: '/activity', label: 'Activity', icon: 'activity' },
  { to: '/policies', label: 'Policies', icon: 'policies' },
  { to: '/secrets', label: 'Secrets', icon: 'secrets' },
  { to: '/system', label: 'System', icon: 'system' },
]
const ADMIN: NavItem = { to: '/admin', label: 'Admin', icon: 'tenants' }
// Admin is for hosted admins only; the server refuses everybody else.
const nav = computed(() => (admin.value && mode.value === 'hosted' ? [...NAV, ADMIN] : NAV))

// A section stays lit on its detail pages (/policies/x, /sandboxes/x).
const isActive = (n: NavItem) =>
  route.path === n.to || (n.to !== '/' && route.path.startsWith(`${n.to}/`)) || (!!n.also && route.path.startsWith(n.also))
</script>

<template>
  <aside id="sidebar" class="sidebar" :class="{ open }" aria-label="Main">
    <div class="brand">
      <RouterLink to="/" class="brand-link" aria-label="SHE BASH Sandbox home" @click="emit('navigate')">
        <img src="/shebash-inline-white.png" alt="SHE BASH" class="logo" width="130" height="14" />
        <span class="product">Sandbox</span>
      </RouterLink>
    </div>
    <nav>
      <ul>
        <li v-for="n in nav" :key="n.to">
          <RouterLink
            :to="n.to"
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
      <span class="pill">{{ mode === 'hosted' ? 'Hosted' : 'Local' }}</span>
      <span v-if="me?.email" class="who ellipsis" :title="me.email">{{ me.email }}</span>
      <span v-else class="who muted">sbx web</span>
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
  background: var(--black);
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
  height: 14px;
  width: auto;
}
.product {
  padding-left: 12px;
  border-left: 1px solid var(--rule-strong);
  font-family: var(--font-head);
  font-weight: 400;
  font-size: 15px;
  line-height: 18px;
  color: var(--text);
}
nav {
  flex: 1;
  padding: 16px 12px;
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
  height: 36px;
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
  color: var(--text);
  background: var(--panel-raised);
}
.nav-link.active::before {
  content: '';
  position: absolute;
  left: -12px;
  top: 8px;
  bottom: 8px;
  width: 2px;
  border-radius: 2px;
  background: var(--white);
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
    transform: translateX(-100%);
    transition: transform 200ms var(--ease);
    box-shadow: var(--shadow);
  }
  .sidebar.open {
    transform: none;
  }
}
</style>
