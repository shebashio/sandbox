<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import type { Sandbox } from '../api/types'
import { confirm } from '../composables/useConfirm'
import { useMe } from '../composables/useMe'
import { useNavigation } from '../composables/useNavigation'
import { useSandboxActions } from '../composables/useSandboxActions'
import { useStats } from '../composables/useStats'
import Dialog from './Dialog.vue'
import Icon from './Icon.vue'
import type { IconName } from './icons'

interface Command {
  label: string
  icon: IconName
  section: string
  run: () => void
}

const nav = useNavigation()
const router = useRouter()
const { noTenant, suspended } = useMe()
const { sandboxes } = useStats()
const { start, stop, busy } = useSandboxActions()
const open = ref(false)
const text = ref('')
const selected = ref(0)

function show() {
  if (document.querySelector('dialog[open]')) return
  text.value = ''
  selected.value = 0
  open.value = true
}
defineExpose({ show })

function shortcut(e: KeyboardEvent) {
  if (!(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== 'k') return
  if (e.target instanceof HTMLElement && e.target.closest('.xterm')) return
  e.preventDefault()
  if (open.value) open.value = false
  else show()
}
onMounted(() => window.addEventListener('keydown', shortcut))
onUnmounted(() => window.removeEventListener('keydown', shortcut))

async function change(s: Sandbox, running: boolean) {
  const action = running ? 'Stop' : 'Start'
  if (await confirm({
    title: `${action} ${s.name}?`,
    message: running ? 'Active sessions will disconnect.' : 'This will boot or resume the sandbox.',
    confirmLabel: action,
    danger: running,
  })) await (running ? stop(s) : start(s))
}

const commands = computed(() => {
  if (!open.value) return []
  const items: Command[] = nav.value
    .filter((n) => !noTenant.value || n.to === '/admin')
    .map((n) => ({ label: n.label, section: 'Go to', icon: n.icon, run: () => router.push(n.to) }))
  if (!noTenant.value && !suspended.value) {
    for (const sandbox of sandboxes.value) {
      const name = sandbox.name || sandbox.id
      if (!name) continue
      const go = (tab: string) => router.push({ name: 'sandbox', params: { name, tab } })
      items.push({ label: name, section: 'Sandbox', icon: 'sandboxes', run: () => go('overview') })
      const running = sandbox.state === 'STATE_RUNNING'
      if (running) items.push({ label: 'Terminal · ' + name, section: 'Open', icon: 'terminal', run: () => go('terminal') })
      items.push({ label: 'Logs · ' + name, section: 'Open', icon: 'list', run: () => go('logs') })
      items.push({ label: 'Checkpoints · ' + name, section: 'Open', icon: 'camera', run: () => go('checkpoints') })
      if (sandbox.id && !busy.value[sandbox.id] && (running || ['STATE_STOPPED','STATE_ERROR','STATE_CREATED'].includes(sandbox.state ?? ''))) {
        items.push({ label: (running ? 'Stop ' : 'Start ') + name, section: 'Action', icon: running ? 'stop' : 'play', run: () => change(sandbox, running) })
      }
    }
  }
  const terms = text.value.trim().toLowerCase().split(/\s+/)
  return items.filter((c) => terms.every((t) => c.label.toLowerCase().includes(t)))
})
watch(text, () => { selected.value = 0 })
watch(() => commands.value.length, (n) => { if (selected.value >= n) selected.value = 0 })
async function step(by: number) {
  const n = commands.value.length
  if (!n) return
  selected.value = (selected.value + by + n) % n
  await nextTick()
  document.getElementById('command-' + selected.value)?.scrollIntoView?.({ block: 'nearest' })
}
async function execute(item?: Command) {
  if (!item) return
  open.value = false
  await nextTick()
  item.run()
}
</script>

<template>
  <Dialog :open="open" title="Commands" :width="590" @close="open = false">
    <input v-model="text" class="input" type="search" autofocus role="combobox" aria-label="Search commands"
      aria-expanded="true" aria-controls="commands" :aria-activedescendant="commands.length ? 'command-' + selected : undefined"
      placeholder="Find a page, sandbox or action…" autocomplete="off"
      @keydown.down.prevent="step(1)" @keydown.up.prevent="step(-1)"
      @keydown.enter.prevent="execute(commands[selected])" />
    <div id="commands" role="listbox" aria-label="Commands">
      <div v-for="(cmd, i) in commands" :id="'command-' + i" :key="cmd.section + cmd.label" role="option"
        :aria-selected="selected === i" @click="execute(cmd)">
        <Icon :name="cmd.icon" /><span class="ellipsis">{{ cmd.label }}</span><small>{{ cmd.section }}</small>
      </div>
    </div>
    <p v-if="!commands.length" role="status" class="muted">No matching commands.</p>
    <template #footer><span class="muted"><kbd>↑</kbd> <kbd>↓</kbd> Move &nbsp; <kbd>Enter</kbd> Select &nbsp; <kbd>Esc</kbd> Close</span></template>
  </Dialog>
</template>

<style scoped>
#commands { margin-top:12px; max-height:45dvh; overflow:auto }
[role=option] { display:flex; align-items:center; gap:12px; padding:11px 12px; border-radius:8px; cursor:pointer }
[role=option]:hover { background:var(--hover) }
[role=option][aria-selected=true] { background:#203326; color:var(--green) }
small { margin-left:auto; color:var(--muted); white-space:nowrap }
</style>
