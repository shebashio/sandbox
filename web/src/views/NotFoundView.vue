<script setup lang="ts">
import { RouterLink } from 'vue-router'
import EmptyState from '../components/EmptyState.vue'
</script>

<template>
  <EmptyState icon="info" title="Page not found" text="There is nothing at this address.">
    <RouterLink to="/" class="btn">Go to sandboxes</RouterLink>
  </EmptyState>
</template>
