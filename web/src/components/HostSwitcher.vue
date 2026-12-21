<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { loadHosts, registry } from '../api/hosts'
import { fleetBase, remote } from '../api/target'

const current = remote ? fleetBase(remote) : '/'
const failed = ref(false)
onMounted(async () => {
  if (registry.value) return
  try { await loadHosts() } catch { failed.value = true }
})

function switchHost(event: Event) {
  const select = event.target as HTMLSelectElement
  const destination = select.value
  select.value = current
  if (destination !== current) window.location.assign(destination)
}
</script>

<template>
  <select class="select target" :class="{ remote }" aria-label="Host for this tab"
    :title="remote ? 'Remote host · ' + remote.name : 'Local controller'" :value="current" @change="switchHost">
    <option value="/">Local workspace</option>
    <option v-for="host in registry?.hosts" :key="fleetBase(host)" :value="fleetBase(host)">
      Remote · {{ host.name }}
    </option>
    <option v-if="failed && !registry" disabled>Host list unavailable</option>
    <option value="/hosts">Manage hosts…</option>
  </select>
</template>

<style scoped>
.target { width:auto; max-width:min(42vw, 260px); font-weight:600; flex:none }
.remote { color:var(--amber); border-color:var(--amber) }
</style>
