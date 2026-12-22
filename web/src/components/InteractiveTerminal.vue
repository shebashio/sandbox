<script setup lang="ts">
import type { FitAddon } from '@xterm/addon-fit'
import type { Terminal } from '@xterm/xterm'
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { connectClusterTerminal } from '../api/kubernetesTerminal'
import { connectTerminal, type TerminalMode } from '../api/terminal'
import type { Sandbox } from '../api/types'
import type { ClusterDetail } from '../composables/useClusterDetail'
import { signalName } from '../lib/format'
import Icon from './Icon.vue'

const props = defineProps<{ sandbox: Sandbox; active: boolean; cluster?: ClusterDetail }>()
type Phase = 'idle' | 'connecting' | 'running' | 'exited' | 'closed'
const phase = ref<Phase>('idle')
const mode = ref<TerminalMode>('attach')
const label = computed(() => mode.value === 'attach' ? 'Agent' : 'Shell')
const pid = ref<number>()
const exitText = ref('')
const error = ref('')
const host = ref<HTMLDivElement>()
const agent = computed(() => {
  if (props.cluster) return props.cluster.agent
  const template = props.sandbox.template
  return template === 'claude' || template === 'codex' || template === 'gemini' ? template : undefined
})
const stopped = computed(() => !props.cluster && props.sandbox.state !== 'STATE_RUNNING')
const blocked = computed(() => {
  const c = props.cluster
  return c && (!c.operator || !c.live || c.box.state !== 'running' || c.disabled || c.executing)
})
const startDisabled = computed(() => phase.value === 'connecting' || blocked.value || props.cluster?.attached)
const canAttach = computed(() => !props.cluster || !!agent.value)

let term: Terminal | undefined
let fit: FitAddon | undefined
let observer: ResizeObserver | undefined
let connection: { close(): void; interrupt(): void } | undefined
let attempt = 0

function refit() {
  if (!props.active || !host.value) return
  try {
    fit?.fit()
  } catch {
    // The tab may not have been laid out yet.
  }
}

watch(() => props.active, async active => {
  if (!active) return
  await nextTick()
  refit()
  if (phase.value === 'running') term?.focus()
})

function finish() {
  connection = undefined
  if (term) term.options.disableStdin = true
  phase.value = exitText.value ? 'exited' : 'closed'
  props.cluster?.setAttached(false)
}

function disconnect() {
  if (phase.value !== 'connecting' && phase.value !== 'running') return
  ++attempt
  connection?.close()
  finish()
}
defineExpose({ disconnect })

watch(blocked, disabled => { if (disabled) disconnect() })
onBeforeUnmount(() => {
  disconnect()
  observer?.disconnect()
  term?.dispose()
})

async function openScreen(current: number) {
  const [{ Terminal }, { FitAddon }] = await Promise.all([import('@xterm/xterm'), import('@xterm/addon-fit')])
  if (current !== attempt || !host.value) return
  // A late frame from a closing socket must never reach the next session.
  observer?.disconnect()
  term?.dispose()
  const screen = new Terminal({
    cursorBlink: true,
    disableStdin: !!props.cluster,
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
    fontSize: 13,
    lineHeight: 1.15,
    scrollback: 5000,
    allowProposedApi: false,
    theme: {
      background: '#000000',
      foreground: '#ffffff',
      cursor: '#73ef4b',
      cursorAccent: '#000000',
      selectionBackground: 'rgba(255,255,255,0.28)',
    },
  })
  term = screen
  fit = new FitAddon()
  screen.loadAddon(fit)
  screen.open(host.value)
  observer = new ResizeObserver(refit)
  observer.observe(host.value)
  refit()
  return screen
}

function ready(screen: Terminal) {
  phase.value = 'running'
  screen.options.disableStdin = false
  refit()
  if (props.active) screen.focus()
}

function openLocal(screen: Terminal, current: number) {
  const local = connectTerminal(screen, props.sandbox.id || props.sandbox.name || '', mode.value, {
    onStarted(value) {
      if (current !== attempt) return
      pid.value = value || undefined
      ready(screen)
      local.resize(screen.cols, screen.rows)
    },
    onExit(code, signal) {
      if (current !== attempt) return
      exitText.value = signal ? 'ended by ' + signalName(signal) : 'exited with code ' + code
      finish()
    },
    onError(message) {
      if (current === attempt) error.value = message
    },
    onClose({ exited, code }) {
      if (current !== attempt || exited) return
      if (!error.value && code !== 1000) error.value = 'The connection closed.'
      finish()
    },
  })
  return { close: local.close, interrupt: () => local.signal(2) }
}

function openCluster(cluster: ClusterDetail, screen: Terminal, current: number) {
  const close = connectClusterTerminal(cluster.api.terminal(cluster.box.id), screen, {
    ready: () => ready(screen),
    ended(result) {
      if (current !== attempt) return
      // Browsers hide the HTTP status of a rejected WebSocket upgrade.
      const failedToOpen = phase.value === 'connecting' && result.error
      if (result.exit !== undefined) exitText.value = 'exited with code ' + result.exit
      error.value = result.error ?? ''
      finish()
      if (failedToOpen) cluster.reauthorize()
    },
  }, mode.value === 'attach' ? cluster.agent : undefined)
  return { close, interrupt: () => screen.input('\x03') }
}

async function start(requested: TerminalMode) {
  const { cluster } = props
  if (startDisabled.value || (requested === 'attach' && !canAttach.value)) return
  disconnect()
  const current = ++attempt
  mode.value = requested
  exitText.value = ''
  error.value = ''
  pid.value = undefined
  phase.value = 'connecting'
  cluster?.setAttached(true)

  try {
    const screen = await openScreen(current)
    if (current !== attempt || !screen) return
    connection = cluster ? openCluster(cluster, screen, current) : openLocal(screen, current)
  } catch {
    if (current !== attempt) return
    error.value = 'Could not open the terminal. Check access and try again.'
    finish()
    cluster?.reauthorize()
  }
}

function interrupt() {
  connection?.interrupt()
  term?.focus()
}
</script>

<template>
  <section class="interactive" aria-label="Interactive terminal">
    <div class="toolbar">
      <div class="left">
        <button
          v-if="canAttach"
          type="button"
          class="btn"
          :class="{ 'btn-primary': agent }"
          :data-testid="cluster && 'kube-agent'"
          :disabled="startDisabled"
          @click="start('attach')"
        >
          <Icon name="terminal" :size="14" /> Attach agent
        </button>
        <button
          type="button"
          class="btn"
          :class="{ 'btn-primary': !agent }"
          :data-testid="cluster && 'kube-terminal'"
          :disabled="startDisabled"
          @click="start('shell')"
        >
          <Icon name="terminal" :size="14" /> Shell
        </button>
        <span class="status" role="status" aria-live="polite">
          <template v-if="phase === 'idle'">{{ stopped ? 'Stopped: connecting starts it first.' : 'Not connected.' }}</template>
          <template v-else-if="phase === 'connecting'">Connecting{{ stopped ? ' (starting the sandbox)' : '' }}…</template>
          <template v-else-if="phase === 'running'">
            {{ label }} · {{ pid === undefined ? 'Connected' : 'pid ' + pid }}
          </template>
          <template v-else-if="phase === 'exited'">{{ label }} {{ exitText }}</template>
          <template v-else>Disconnected.</template>
        </span>
      </div>
      <div class="right">
        <button v-if="phase === 'running'" type="button" class="btn btn-sm btn-ghost" title="Send Ctrl-C" @click="interrupt">
          Interrupt
        </button>
        <button v-if="phase === 'running' || phase === 'connecting'" type="button" class="btn btn-sm"
          :data-testid="cluster && 'kube-disconnect'" @click="disconnect">
          Disconnect
        </button>
        <button v-if="phase === 'exited' || phase === 'closed'" type="button" class="btn btn-sm"
          :disabled="startDisabled || (mode === 'attach' && !canAttach)" @click="start(mode)">
          <Icon name="refresh" :size="13" /> Reconnect
        </button>
      </div>
    </div>
    <p v-if="cluster?.attached" class="muted">
      {{ cluster.box.saveMode === 'disk' ? 'Save closes terminals first.' : 'Disconnect all terminals before saving.' }}
    </p>
    <p v-if="error" class="err" role="alert"><Icon name="alert" :size="14" /> {{ error }}</p>
    <div class="screen">
      <div ref="host" class="xterm-host" aria-label="Terminal" />
      <div v-if="phase === 'idle'" class="overlay">
        <p>
          Open <template v-if="canAttach">the {{ agent ? agent + ' agent' : 'agent' }} or </template>
          a {{ cluster ? 'shell' : 'login shell' }} in <strong>{{ sandbox.name }}</strong>.
        </p>
        <p v-if="cluster" class="muted">Unprivileged shell in /workspace</p>
        <p v-else class="muted">Closing the tab or disconnecting hangs up the process (SIGHUP).</p>
        <p v-if="cluster && agent && sandbox.policy === 'deny-all'" class="muted">
          Agents are offline. The deny-all policy blocks model APIs and sign-in.
        </p>
      </div>
    </div>
  </section>
</template>

<style scoped>
.interactive {
  display: flex;
  flex-direction: column;
  flex: 1;
  min-height: 420px;
  gap: var(--sp-3);
}
.toolbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: var(--sp-3);
  flex-wrap: wrap;
}
.left,
.right {
  display: flex;
  align-items: center;
  gap: var(--sp-2);
  flex-wrap: wrap;
}
.status {
  margin-left: var(--sp-2);
  color: var(--muted);
  font-size: var(--fs-sm);
}
.err {
  display: flex;
  align-items: center;
  gap: 6px;
  color: var(--red);
  font-size: var(--fs-sm);
}
.screen {
  position: relative;
  flex: 1;
  min-height: 360px;
  padding: 10px 0 10px 12px;
  border: 1px solid var(--rule);
  border-radius: var(--radius-lg);
  background: #000;
  overflow: hidden;
}
.xterm-host {
  position: absolute;
  inset: 10px 4px 10px 12px;
}
.overlay {
  position: absolute;
  inset: 0;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  text-align: center;
  background: rgba(0, 0, 0, 0.85);
  font-size: var(--fs-sm);
  color: var(--text-2);
}
</style>
