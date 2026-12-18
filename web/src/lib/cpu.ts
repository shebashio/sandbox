import { big, num } from '../api/proto'
import type { GuestStats, SandboxStatsResponse } from '../api/types'

/**
 * The busy share of CPU time between two samples, 0–100, as the terminal
 * dashboard computes it. null when there is no earlier sample, no time
 * passed, or a counter went back (the guest rebooted).
 */
export function cpuPct(before: GuestStats | undefined, now: GuestStats): number | null {
  if (!before) return null
  const total = big(now.cpuTotalTicks) - big(before.cpuTotalTicks)
  const busy = big(now.cpuBusyTicks) - big(before.cpuBusyTicks)
  if (total <= 0n || busy < 0n) return null
  const pct = (Number(busy) / Number(total)) * 100
  return Math.min(100, Math.max(0, pct))
}

export interface Usage {
  cpuPct: number | null
  memUsed: number
  memTotal: number
}

/**
 * Usage per sandbox id from a new stats response, given the previous raw
 * samples. Returns the usage and the samples to keep for the next tick;
 * sandboxes missing from the response (stopped) drop out.
 */
export function computeUsage(
  prev: ReadonlyMap<string, GuestStats>,
  resp: SandboxStatsResponse | undefined,
): { usage: Map<string, Usage>; samples: Map<string, GuestStats> } {
  const usage = new Map<string, Usage>()
  const samples = new Map<string, GuestStats>()
  for (const s of resp?.sandboxes ?? []) {
    const id = s.sandboxId ?? ''
    const now = s.stats ?? {}
    if (!id) continue
    const total = num(now.memTotalBytes)
    usage.set(id, {
      cpuPct: cpuPct(prev.get(id), now),
      memUsed: Math.max(0, total - num(now.memAvailableBytes)),
      memTotal: total,
    })
    samples.set(id, now)
  }
  return { usage, samples }
}
