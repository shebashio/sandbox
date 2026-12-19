<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { request } from '../api/client'
import PageHeader from '../components/PageHeader.vue'

interface Settings {
  enabled: boolean
  host: string | null
}

const settings = ref<Settings>()
const endpoint = ref<HTMLInputElement>()
const busy = ref(false)
const error = ref('')

async function update(enabled?: boolean) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  const url = endpoint.value?.value
  if (endpoint.value) endpoint.value.value = ''
  try {
    settings.value = enabled === undefined
      ? await request<Settings>('GET', '/api/v1/hooks')
      : await request<Settings>('PUT', '/api/v1/hooks', enabled ? { enabled, url } : { enabled })
  } catch (e) {
    error.value = e instanceof Error ? e.message : 'Could not read or save webhook settings.'
  } finally {
    busy.value = false
  }
}

onMounted(() => update())
</script>

<template>
  <section class="view" aria-labelledby="hooks-title">
    <PageHeader heading-id="hooks-title" title="Lifecycle webhooks"
      subtitle="Send sandbox IDs and state changes to one HTTPS receiver." />
    <div class="settings card card-pad">
      <p role="status">
        <template v-if="settings"><strong>{{ settings.enabled ? 'Enabled for ' + settings.host : 'Disabled' }}</strong></template>
        <template v-else-if="busy">Loading settings…</template>
      </p>
      <p class="muted">Run <code>sbx hooks run</code> in one terminal to deliver events. The worker polls every two seconds. This page shows saved settings only.</p>
      <p v-if="error" class="danger-text" role="alert">{{ error }}</p>
      <button v-if="!settings && !busy" class="btn" @click="update()">Retry</button>
      <form v-if="settings" @submit.prevent="update(true)">
        <div class="field">
          <label for="hook-url">HTTPS endpoint</label>
          <input id="hook-url" ref="endpoint" class="input mono" type="password" required
            autocomplete="off" spellcheck="false" maxlength="2048" :disabled="busy"
            placeholder="https://hooks.example.org/path" aria-describedby="hook-help" />
          <p id="hook-help" class="muted">Use a public DNS name and a path without query parameters. The URL is stored in an owner-only file on this Mac or Linux host. Only the hostname is shown after saving.</p>
        </div>
        <div class="actions">
          <button class="btn btn-accent" :disabled="busy">{{ settings.enabled ? 'Replace endpoint' : 'Enable webhook' }}</button>
          <button v-if="settings.enabled" type="button" class="btn" :disabled="busy" @click="update(false)">Disable and forget</button>
        </div>
      </form>
    </div>
  </section>
</template>

<style scoped>
.settings, form { display: grid; gap: var(--sp-4); max-width: 38rem; overflow-wrap: anywhere; }
.actions { display: flex; flex-wrap: wrap; gap: var(--sp-2); }
.muted { font-size: var(--fs-sm); }
</style>
