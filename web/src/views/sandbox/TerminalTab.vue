<script setup lang="ts">
import { FitAddon } from '@xterm/addon-fit'
import { Terminal } from '@xterm/xterm'
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { connectTerminal, type TerminalConnection, type TerminalMode } from '../../api/terminal'
import type { Sandbox } from '../../api/types'
import Icon from '../../components/Icon.vue'
import { signalName } from '../../lib/format'

const props = defineProps<{ sandbox: Sandbox; active: boolean }>()

type Phase = 'idle' | 'connecting' | 'running' | 'exited' | 'closed'
const phase = ref<Phase>('idle')
const mode = ref<TerminalMode>('attach')
const pid = ref(0)
const exit = ref<{ code: number; signal: number } | null>(null)
const error = ref<string | null>(null)
const host = ref<HTMLDivElement | null>(null)

let term: Terminal | null = null
let fit: FitAddon | null = null
let conn: TerminalConnection | null = null
let observer: ResizeObserver | null = null

const isAgent = computed(() => ['claude', 'codex', 'gemini'].includes(props.sandbox.template ?? ''))
const stopped = computed(() => props.sandbox.state !== 'STATE_RUNNING')

function refit() {
  if (!fit || !host.value || host.value.offsetParent === null) return
  try {
    fit.fit()
  } catch {
    // Not laid out yet.
  }
}

onMounted(() => {
  term = new Terminal({
    cursorBlink: true,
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
  fit = new FitAddon()
  term.loadAddon(fit)
  if (host.value) {
    term.open(host.value)
    observer = new ResizeObserver(() => refit())
    observer.observe(host.value)
  }
  void nextTick(refit)
})

watch(
  () => props.active,
  (a) => {
    if (a) void nextTick(() => {
      refit()
      if (phase.value === 'running') term?.focus()
    })
  },
)

function start(m: TerminalMode) {
  if (!term) return
  conn?.close()
  mode.value = m
  exit.value = null
  error.value = null
  pid.value = 0
  phase.value = 'connecting'
  term.reset()
  refit()
  const name = props.sandbox.id || props.sandbox.name || ''
  conn = connectTerminal(term, name, m, {
    onStarted: (p) => {
      pid.value = p
      phase.value = 'running'
      refit()
      conn?.resize(term?.cols ?? 80, term?.rows ?? 24)
      term?.focus()
    },
    onExit: (code, signal) => {
      exit.value = { code, signal }
      phase.value = 'exited'
    },
    onError: (msg) => {
      error.value = msg
    },
    onClose: ({ exited, code }) => {
      if (exited) return
      if (phase.value !== 'exited') {
        phase.value = 'closed'
        if (!error.value && code !== 1000) error.value = 'The connection closed.'
      }
    },
  })
}

function disconnect() {
  conn?.close()
}

function interrupt() {
  conn?.signal(2)
  term?.focus()
}

onBeforeUnmount(() => {
  conn?.close()
  observer?.disconnect()
  term?.dispose()
})

const exitText = computed(() => {
  const e = exit.value
  if (!e) return ''
  return e.signal ? `ended by ${signalName(e.signal)}` : `exited with code ${e.code}`
})
</script>

<template>
  <div class="term-tab">
    <div class="toolbar">
      <div class="left">
        <button
          type="button"
          class="btn"
          :class="{ 'btn-primary': isAgent }"
          :disabled="phase === 'connecting'"
          @click="start('attach')"
        >
          <Icon name="terminal" :size="14" /> Attach agent
        </button>
        <button type="button" class="btn" :class="{ 'btn-primary': !isAgent }" :disabled="phase === 'connecting'" @click="start('shell')">
          <Icon name="terminal" :size="14" /> Shell
        </button>
        <span class="status" role="status" aria-live="polite">
          <template v-if="phase === 'idle'">{{ stopped ? 'Stopped: connecting starts it first.' : 'Not connected.' }}</template>
          <template v-else-if="phase === 'connecting'">Connecting{{ stopped ? ' (starting the sandbox)' : '' }}…</template>
          <template v-else-if="phase === 'running'">{{ mode === 'attach' ? 'Agent' : 'Shell' }} · pid {{ pid }}</template>
          <template v-else-if="phase === 'exited'">{{ mode === 'attach' ? 'Agent' : 'Shell' }} {{ exitText }}</template>
          <template v-else>Disconnected.</template>
        </span>
      </div>
      <div class="right">
        <button v-if="phase === 'running'" type="button" class="btn btn-sm btn-ghost" title="Send SIGINT (Ctrl-C)" @click="interrupt">
          Interrupt
        </button>
        <button v-if="phase === 'running' || phase === 'connecting'" type="button" class="btn btn-sm" @click="disconnect">
          Disconnect
        </button>
        <button v-if="phase === 'exited' || phase === 'closed'" type="button" class="btn btn-sm" @click="start(mode)">
          <Icon name="refresh" :size="13" /> Reconnect
        </button>
      </div>
    </div>
    <p v-if="error" class="err" role="alert"><Icon name="alert" :size="14" /> {{ error }}</p>
    <div class="screen" :class="{ dim: phase === 'idle' }">
      <div ref="host" class="xterm-host" aria-label="Terminal" />
      <div v-if="phase === 'idle'" class="overlay">
        <p>Open the {{ isAgent ? `${sandbox.template} agent` : 'agent' }} or a login shell in <strong>{{ sandbox.name }}</strong>.</p>
        <p class="muted">Closing the tab or disconnecting hangs up the process (SIGHUP).</p>
      </div>
    </div>
  </div>
</template>

<style scoped>
.term-tab {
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
