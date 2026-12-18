import { computed, ref, shallowRef } from 'vue'
import { EventStream } from '../api/sse'
import type { GuestStats, Sandbox, StatsSnapshot } from '../api/types'
import { computeUsage, type Usage } from '../lib/cpu'
import { whenTenantReady } from './useMe'

/** CPU samples kept per sandbox for sparklines (one a second). */
export const HISTORY = 60

const sandboxes = shallowRef<Sandbox[]>([])
const usage = shallowRef<Map<string, Usage>>(new Map())
const history = shallowRef<Map<string, number[]>>(new Map())
const loaded = ref(false)
let samples = new Map<string, GuestStats>()
let stream: EventStream | null = null

/** Applies one `snapshot` from /api/v1/stream/stats. */
export function applySnapshot(snap: StatsSnapshot): void {
  const list = [...(snap.sandboxes ?? [])].sort((a, b) => (a.name ?? '').localeCompare(b.name ?? ''))
  sandboxes.value = list
  const next = computeUsage(samples, snap.stats)
  samples = next.samples
  usage.value = next.usage
  const h = new Map<string, number[]>()
  for (const [id, u] of next.usage) {
    const before = history.value.get(id) ?? []
    h.set(id, u.cpuPct === null ? before : [...before, u.cpuPct].slice(-HISTORY))
  }
  history.value = h
  loaded.value = true
}

/** Tests only. */
export function resetStats(): void {
  sandboxes.value = []
  usage.value = new Map()
  history.value = new Map()
  samples = new Map()
  loaded.value = false
}

/**
 * The live sandbox list and their CPU/memory, from one stats stream shared
 * by the whole app (top bar, list and details).
 */
export function useStats() {
  if (!stream) {
    const created = new EventStream({ snapshot: (d) => applySnapshot(d as StatsSnapshot) })
    stream = created
    whenTenantReady(() => created.open('/api/v1/stream/stats'))
  }
  const s = stream
  const running = computed(() => sandboxes.value.filter((x) => x.state === 'STATE_RUNNING'))
  const summary = computed(() => {
    const us = running.value.map((x) => usage.value.get(x.id ?? '')).filter((u): u is Usage => !!u)
    const cpus = us.map((u) => u.cpuPct).filter((c): c is number => c !== null)
    return {
      total: sandboxes.value.length,
      running: running.value.length,
      avgCpu: cpus.length ? cpus.reduce((a, b) => a + b, 0) / cpus.length : null,
      memUsed: us.reduce((a, u) => a + u.memUsed, 0),
      memTotal: us.reduce((a, u) => a + u.memTotal, 0),
      reporting: us.length,
    }
  })
  return {
    sandboxes,
    usage,
    history,
    loaded,
    running,
    summary,
    status: s.status,
    lastError: s.lastError,
    reconnect: () => s.reconnect(),
    byName: (name: string) => sandboxes.value.find((x) => x.name === name || x.id === name),
  }
}
