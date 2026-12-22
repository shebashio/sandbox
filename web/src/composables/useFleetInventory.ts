import { ref, shallowRef, watch, type Ref } from 'vue'
import { errorMessage, request } from '../api/client'
import { fleetBase } from '../api/target'
import { ALL_STATES, type Sandbox } from '../api/types'

type Machine = Required<Pick<Sandbox, 'id' | 'name' | 'template' | 'policy' | 'cpus' | 'memoryMib' | 'createdAtUnix' | 'state'>>
interface Host {
  name: string
  generation: string | null
  error: string | null
  sandboxes: Machine[]
}

function validMachine(s: Machine) {
  return typeof s?.id === 'string' && /^[a-f0-9]{12}$/.test(s.id)
    && [s.name, s.template, s.policy, s.memoryMib, s.createdAtUnix].every(v => typeof v === 'string')
    && Number.isInteger(s.cpus) && s.cpus >= 0 && ALL_STATES.includes(s.state)
    && /^\d+$/.test(s.memoryMib) && /^-?\d+$/.test(s.createdAtUnix)
    && Number.isFinite(new Date(Number(s.createdAtUnix) * 1000).getTime())
}

function parseHosts(data: { hosts: Host[] }) {
  if (!Array.isArray(data?.hosts) || !data.hosts.length) throw new Error('Invalid fleet response.')
  const seen = new Set<string>()
  return data.hosts.map((host, index) => {
    const { name, generation, error, sandboxes } = host
    // Only the explicit local entry may generate controller links. fleetBase
    // validates both the remote alias and its generation before building URLs.
    const local = name === 'local'
    if (local !== (index === 0) || local !== (generation === null)
      || seen.has(name) || (error !== null && (typeof error !== 'string' || !error.trim()))) {
      throw new Error('Invalid fleet registration.')
    }
    seen.add(name)
    const base = generation === null ? '/' : fleetBase({ name, generation })
    if (!Array.isArray(sandboxes) || !sandboxes.every(validMachine)
      || new Set(sandboxes.map(s => s.id)).size !== sandboxes.length) {
      return { name, generation, base, error: 'Invalid sandbox list.', sandboxes: [] }
    }
    return { name, generation, base, error, sandboxes: error ? [] : sandboxes }
  })
}

export function useFleetInventory(controller: Ref<boolean>) {
  const hosts = shallowRef<ReturnType<typeof parseHosts>>([])
  const updated = ref<Date | null>(null)
  const busy = ref(false)
  const failure = ref('')
  let active: AbortController | undefined
  async function refresh(afterWrite = false) {
    if (!controller.value || (active && !afterWrite)) return
    active?.abort()
    const abort = new AbortController()
    active = abort
    busy.value = true
    try {
      const data = await request<{ hosts: Host[] }>('GET', '/api/v1/fleet/sandboxes', undefined, { signal: abort.signal, cache: 'no-store' })
      if (abort.signal.aborted) return
      hosts.value = parseHosts(data)
      updated.value = new Date()
      failure.value = ''
    } catch (e) {
      if (!abort.signal.aborted) failure.value = errorMessage(e)
    } finally {
      if (active === abort) {
        active = undefined
        busy.value = false
      }
    }
  }

  watch(controller, (enabled, _, cleanup) => {
    if (!enabled) return
    void refresh()
    const refreshVisible = () => { if (!document.hidden) void refresh() }
    const timer = window.setInterval(refreshVisible, 30_000)
    document.addEventListener('visibilitychange', refreshVisible)
    cleanup(() => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshVisible)
      active?.abort()
      active = undefined
      busy.value = false
      hosts.value = []
      updated.value = null
    })
  }, { immediate: true })
  return { hosts, updated, busy, failure, refresh }
}
