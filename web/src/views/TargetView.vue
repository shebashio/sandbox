<script setup lang="ts">
import { computed, inject, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { clusterDirectory } from '../composables/useClusters'
import { useMe } from '../composables/useMe'
import KubernetesWorkspace from '../components/KubernetesWorkspace.vue'
import NetworkView from './NetworkView.vue'
import NotFoundView from './NotFoundView.vue'
import SandboxDetailView from './SandboxDetailView.vue'

const route = useRoute()
const router = useRouter()
const { standalone } = useMe()
const { clusters, failure, loading, refresh, scope } = inject(clusterDirectory)!
const network = computed(() => route.name === 'network')
const guest = computed(() => String(route.params.name ?? ''))
const local = computed(() => !standalone.value && route.query.cluster === undefined)
const selected = computed(() => clusters.value?.find(c => c.name === route.query.cluster))
// Scope streams and terminals to the authorization and guest, independent of the tab.
const targetKey = computed(() => JSON.stringify([scope.value, selected.value?.name, selected.value?.role, guest.value]))

// Pin a lone standalone cluster in the URL so a later directory change cannot retarget the stream.
watch([network, clusters, () => route.query.cluster], ([global, list, name]) => {
  if (global && standalone.value && name === undefined && list?.length === 1 && !failure.value) {
    void router.replace({ name: 'network', query: { cluster: list[0]!.name } })
  }
}, { immediate: true })

function selectCluster(event: Event) {
  void router.push({ name: 'network', query: { cluster: (event.target as HTMLSelectElement).value } })
}
</script>

<template>
  <!-- Never mount a daemon view while resolving a cluster URL. -->
  <SandboxDetailView v-if="local && !network" :name="guest" :tab="String(route.params.tab ?? '')" />
  <NetworkView v-else-if="local" />
  <NotFoundView v-else-if="!scope || (!network && route.query.cluster === undefined)" />
  <div v-else-if="failure" role="alert">
    Could not verify cluster access. {{ failure }}
    <button class="btn btn-sm" :disabled="loading" @click="refresh">Retry</button>
  </div>
  <p v-else-if="!clusters" role="status">Checking cluster access…</p>
  <div v-else-if="!selected">
    <p role="alert">{{ route.query.cluster === undefined && clusters.length ? 'Choose a cluster' : 'Cluster unavailable' }}</p>
    <select v-if="network && clusters.length" class="select" aria-label="Cluster" @change="selectCluster">
      <option value="" disabled selected>Choose a cluster</option>
      <option v-for="c in clusters" :key="c.name" :value="c.name">{{ c.name }}</option>
    </select>
    <RouterLink v-else to="/" class="btn">Back to sandboxes</RouterLink>
  </div>
  <NetworkView v-else-if="network" :key="targetKey" :cluster="selected">
    <select v-if="clusters.length > 1" class="select" aria-label="Cluster" :value="selected.name" @change="selectCluster">
      <option v-for="c in clusters" :key="c.name" :value="c.name">{{ c.name }}</option>
    </select>
  </NetworkView>
  <KubernetesWorkspace v-else :key="targetKey" :cluster="selected" :guest-id="guest"
    :unverified="false" @reauthorize="refresh" />
</template>
