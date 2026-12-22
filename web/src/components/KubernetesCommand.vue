<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef } from 'vue'
import { ApiError, errorMessage } from '../api/client'
import { commandError, type CommandResult } from '../api/kubernetes'
import type { ClusterDetail } from '../composables/useClusterDetail'
import Icon from './Icon.vue'

const props = defineProps<{ cluster: ClusterDetail }>()
const command = ref('')
const invalid = computed(() => commandError(command.value))
const blocked = computed(() => {
  const { operator, box, disabled, executing, attached } = props.cluster
  return !operator || box.state !== 'running' || disabled || executing || attached
})
const result = shallowRef<CommandResult>()
const execError = ref('')
let pending: AbortController | undefined

async function execute() {
  if (pending || blocked.value || !command.value.trim() || invalid.value) return
  const { cluster } = props
  const request = new AbortController()
  pending = request
  cluster.setExecuting(true)
  result.value = undefined
  execError.value = ''
  try {
    const response = await cluster.api.exec(cluster.box.id, command.value, request.signal)
    if (!request.signal.aborted) result.value = response
  } catch (e) {
    if (request.signal.aborted) return
    execError.value = errorMessage(e)
    if (e instanceof ApiError && [403, 404].includes(e.status)) cluster.reauthorize()
  } finally {
    if (!request.signal.aborted) {
      pending = undefined
      cluster.setExecuting(false)
      cluster.refreshEvents()
    }
  }
}

onScopeDispose(() => {
  if (pending) {
    pending.abort()
    props.cluster.setExecuting(false)
  }
})
</script>

<template>
  <section class="shell" aria-label="Run a command">
    <form class="field" @submit.prevent="execute">
      <label for="kube-command"><Icon name="terminal" /> Command</label>
      <p id="kube-command-info" class="hint">Noninteractive <code>sh -lc</code> · 15 second limit · Combined output is limited.</p>
      <textarea id="kube-command" v-model="command" class="textarea mono" rows="2" placeholder="ls -la /workspace"
        aria-describedby="kube-command-info" spellcheck="false" autocapitalize="off" :disabled="blocked" />
      <p v-if="invalid" class="error" role="alert">{{ invalid }}</p>
      <div class="run">
        <span role="status" class="num" :class="result?.exitCode ? 'danger-text' : 'muted'">
          {{ cluster.executing ? 'Running…' : result ? 'Exit code ' + result.exitCode : '' }}
        </span>
        <button class="btn btn-sm" type="submit" data-testid="kube-exec"
          :disabled="blocked || !command.trim() || !!invalid"><Icon name="play" :size="14" /> Run command</button>
      </div>
    </form>
    <p v-if="execError" role="alert" class="danger-text">{{ execError }} The command was not retried.</p>
    <pre v-if="result" tabindex="0" aria-label="Command output" data-testid="kube-output">{{ result.output || '(no output)' }}</pre>
  </section>
</template>

<style scoped>
.run, label { display:flex; align-items:center; gap:8px; flex-wrap:wrap }
.run { justify-content:space-between }
.shell { background:var(--bg); border:1px solid var(--rule); padding:14px; border-radius:var(--radius) }
.textarea { color:var(--text); line-height:1.55 }
.run { margin-top:4px }
.run button { height:32px }
pre, .danger-text { margin:12px 0 0; max-height:20rem; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere }
pre { padding-top:12px; border-top:1px solid var(--rule) }
</style>
