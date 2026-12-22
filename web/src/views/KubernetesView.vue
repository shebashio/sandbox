<script setup lang="ts">
import { computed, inject, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { invalidTarget, remote } from '../api/target'
import { clusterDirectory, useClusters } from '../composables/useClusters'
import { clusterSandboxLocation, clusterView, clusterViews } from '../composables/useNavigation'
import { useMe } from '../composables/useMe'
import EmptyState from '../components/EmptyState.vue'
import Icon from '../components/Icon.vue'
import KubernetesWorkspace from '../components/KubernetesWorkspace.vue'
import PageHeader from '../components/PageHeader.vue'
import NotFoundView from './NotFoundView.vue'

const route = useRoute()
const router = useRouter()
const { me, error, suspended, standalone } = useMe()
const view = computed(() => standalone.value ? clusterView(route.query.view) : 'workspace')
const { scope, clusters, failure, loading, refresh } = inject(clusterDirectory, null) ?? useClusters()
// Never silently move an operator to another cluster when discovery changes order.
const first = ref<string>()
watch([scope, clusters], ([key, list], [previous]) => {
  if (key !== previous) first.value = undefined
  first.value ??= list?.[0]?.name
}, { immediate: true })
const current = computed(() => clusters.value?.find(c =>
  c.name === (route.query.cluster === undefined && route.query.sandbox === undefined ? first.value : route.query.cluster)))
// Old bookmarks selected the guest and tab in the workspace query.
const legacy = computed(() => route.name === 'kubernetes' && (route.query.view === 'network'
  || (route.query.sandbox !== undefined && view.value !== 'operations')))
const redirect = computed(() => {
  if (!legacy.value) return
  const { cluster, sandbox, tab, view } = route.query
  if (sandbox === undefined) {
    return { name: 'network', query: { cluster: cluster === undefined && !standalone.value ? null : cluster } }
  } else if (typeof cluster === 'string' && typeof sandbox === 'string' && sandbox) {
    const section = view === 'network' || view === 'activity' ? view : typeof tab === 'string' ? tab : ''
    return clusterSandboxLocation(cluster, sandbox, section)
  }
})
watch(redirect, to => { if (to) void router.replace(to) }, { immediate: true })
function switchCluster(event: Event) {
  void router.push({ name: 'kubernetes', query: { view: standalone.value ? route.query.view : undefined, cluster: (event.target as HTMLSelectElement).value } })
}
</script>

<template>
  <NotFoundView v-if="remote || invalidTarget || (me && !scope && !suspended)" />
  <p v-else-if="legacy && !redirect" role="alert">Cluster or sandbox unavailable.</p>
  <p v-else-if="redirect" role="status">Checking cluster and sandbox…</p>
  <section v-else aria-labelledby="kubernetes-title" class="kubernetes">
    <PageHeader :title="clusterViews[view].label" heading-id="kubernetes-title" :subtitle="clusterViews[view].subtitle">
      <template v-if="clusters?.length">
        <label for="kube-cluster" class="muted">Cluster</label>
        <select id="kube-cluster" class="select" :value="current?.name ?? ''" @change="switchCluster">
          <option v-if="!current" value="" disabled>Choose a cluster</option>
          <option v-for="c in clusters" :key="c.name" :value="c.name">{{ c.name }}</option>
        </select>
        <span v-if="current && !standalone" class="pill">{{ current.role === 'operator' ? 'Operator' : 'Viewer · read only' }}</span>
      </template>
    </PageHeader>
    <p v-if="suspended" class="muted">Kubernetes access is suspended.</p>
    <p v-else-if="error" role="alert">{{ error }}</p>
    <template v-else>
      <div v-if="failure" class="discovery" role="alert">
        Could not verify cluster access. {{ failure }}
        <button class="btn btn-sm" :disabled="loading" @click="refresh">Retry</button>
      </div>
      <KubernetesWorkspace v-if="current" :key="JSON.stringify([scope, current.name, current.role])"
        :cluster="current" :view="standalone ? view : undefined" :unverified="!!failure" @reauthorize="refresh" />
      <p v-else-if="!clusters && !failure" role="status" class="muted">Checking cluster access…</p>
      <EmptyState v-else-if="!failure" icon="cluster"
        :title="clusters?.length ? 'Cluster unavailable' : 'No Kubernetes clusters available'"
        :text="clusters?.length ? 'Select another authorized cluster.' : 'Ask your administrator for cluster access.'">
        <button class="btn" :disabled="loading" @click="refresh"><Icon name="refresh" /> Check again</button>
      </EmptyState>
    </template>
  </section>
</template>

<style scoped>
.kubernetes { min-width:0; font-size:var(--fs-sm) }
.select { width:auto; max-width:min(245px, 70vw); font-weight:600 }
.discovery { padding:12px; margin-bottom:16px; border-left:3px solid var(--amber); overflow-wrap:anywhere }
.discovery button { margin-left:8px }
</style>
