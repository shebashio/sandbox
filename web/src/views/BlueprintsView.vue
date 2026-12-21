<script setup lang="ts">
import { remote } from '../api/target'
import { creation } from '../composables/useSandboxCreation'
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { deleteBlueprint, downloadBlueprint, listBlueprints, type Blueprint } from '../api/blueprints'
import type { Sandbox } from '../api/types'
import { confirm } from '../composables/useConfirm'
import EmptyState from '../components/EmptyState.vue'
import PageHeader from '../components/PageHeader.vue'
import Icon from '../components/Icon.vue'
import NewSandboxDialog from '../components/NewSandboxDialog.vue'

const router = useRouter()
const items = ref<Blueprint[]>([])
const selected = ref<Blueprint>()
const open = ref(false)
const loading = ref(true)
const error = ref('')

async function refresh() {
  loading.value = true
  error.value = ''
  try { items.value = await listBlueprints() }
  catch (e) { error.value = String(e) }
  finally { loading.value = false }
}
onMounted(refresh)

async function remove(b: Blueprint) {
  if (!await confirm({ title: `Delete blueprint “${b.name}”?`, message: 'Existing sandboxes are unaffected.',
    confirmLabel: 'Delete blueprint', danger: true })) return
  try {
    await deleteBlueprint(b.name)
    await refresh()
  } catch (e) { error.value = String(e) }
}

function launch(b?: Blueprint) {
  selected.value = b
  open.value = true
}

function created(s: Sandbox) {
  open.value = false
  void router.push({ name: 'sandbox', params: { name: s.name ?? s.id } })
}
</script>

<template>
  <section class="blueprints">
    <PageHeader title="Blueprints" :subtitle="remote
      ? 'Blueprints are stored on the controller. Launches run on ' + remote.name + '.'
      : 'Reuse an agent, resources and policy. Choose a workspace each time you launch.'">
      <button class="btn btn-primary" :disabled="!!creation" @click="launch()"><Icon name="plus" /> New or import</button>
    </PageHeader>
    <p v-if="error" role="alert">{{ error }} <button class="btn" @click="refresh">Retry</button></p>
    <p v-else-if="loading">Loading…</p>
    <EmptyState v-else-if="!items.length" icon="blueprints" title="No saved blueprints"
      text="Open New or import, configure the sandbox, then select Save blueprint. You can save settings without creating a VM." />
    <article class="card" v-for="b in items" :key="b.name">
      <div>
        <strong>{{ b.name }}</strong>
        <p class="muted">{{ b.template }} · {{ b.cpus || 'Default' }} CPUs · {{ b.memoryMib ? b.memoryMib + ' MiB' : 'Default memory' }}
          · {{ b.policy || 'Default policy' }} · Idle stop {{ b.idleStop || 'default' }} · {{ b.gitClone ? 'Clone' : 'Mount' }}</p>
      </div>
      <button class="btn btn-primary" :disabled="!!creation" @click="launch(b)">Use</button>
      <button class="btn" @click="downloadBlueprint(b)">Export</button>
      <button class="btn btn-danger" @click="remove(b)">Delete</button>
    </article>
    <NewSandboxDialog :key="selected?.name ?? 'new'" :open="open" :blueprint="selected" :expand-blueprints="!selected"
      @close="open = false" @saved="refresh" @created="created" />
  </section>
</template>

<style scoped>

article { display: flex; align-items: center; flex-wrap: wrap; gap: 10px; }
article { padding: 18px; margin-bottom:12px; overflow-wrap:anywhere; }
article div { flex: 1 1 260px; }
p { margin-block: 6px; }
</style>
