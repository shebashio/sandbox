<script setup lang="ts">
import ActivityFeed from '../components/ActivityFeed.vue'
import PageHeader from '../components/PageHeader.vue'
</script>

<template>
  <section class="view" aria-labelledby="act-title">
    <PageHeader heading-id="act-title" title="Activity" subtitle="Every program started in a sandbox, as the command monitor saw it. Latest first." />
    <ActivityFeed accent-live />
  </section>
</template>

<style scoped>
.view {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 0;
}
</style>
