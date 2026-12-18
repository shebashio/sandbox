<script setup lang="ts">
import { RouterLink } from 'vue-router'
import { useMe } from '../composables/useMe'
import EmptyState from './EmptyState.vue'

const { me } = useMe()
</script>

<template>
  <EmptyState
    icon="tenants"
    title="This account has no tenant"
    :text="`${me?.email ?? 'This account'} is an administrator without sandboxes of its own. Sandboxes, policies and secrets belong to tenants; manage those from Admin.`"
  >
    <RouterLink to="/admin" class="btn">Open Admin</RouterLink>
  </EmptyState>
</template>
