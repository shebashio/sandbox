import { describe, expect, it } from 'vitest'
import type { GuestStats } from '../src/api/types'
import { computeUsage, cpuPct } from '../src/lib/cpu'

const stats = (busy: number, total: number, mem = 0, avail = 0): GuestStats => ({
  cpuBusyTicks: String(busy),
  cpuTotalTicks: String(total),
  memTotalBytes: String(mem),
  memAvailableBytes: String(avail),
})

describe('cpuPct', () => {
  it('is the busy share of the ticks between two samples', () => {
    expect(cpuPct(stats(100, 1000), stats(150, 1200))).toBe(25)
  })
  it('needs two samples', () => {
    expect(cpuPct(undefined, stats(1, 2))).toBeNull()
  })
  it('is null when no time passed or a counter went back (reboot)', () => {
    expect(cpuPct(stats(10, 100), stats(10, 100))).toBeNull()
    expect(cpuPct(stats(500, 5000), stats(10, 100))).toBeNull()
    expect(cpuPct(stats(500, 100), stats(400, 200))).toBeNull()
  })
  it('clamps to 0–100 and handles missing (default) fields', () => {
    expect(cpuPct({}, stats(300, 100))).toBe(100)
    expect(cpuPct({}, { cpuTotalTicks: '100' })).toBe(0)
  })
  it('stays exact for counters past 2^53', () => {
    const big = 2n ** 60n
    const before = { cpuBusyTicks: String(big), cpuTotalTicks: String(big * 2n) }
    const after = { cpuBusyTicks: String(big + 3n), cpuTotalTicks: String(big * 2n + 4n) }
    expect(cpuPct(before, after)).toBe(75)
  })
})

describe('computeUsage', () => {
  it('computes CPU from the previous tick and memory in use, and keeps samples for the next tick', () => {
    const first = computeUsage(new Map(), {
      sandboxes: [{ sandboxId: 'a', stats: stats(0, 0, 2048, 1024) }],
    })
    expect(first.usage.get('a')).toEqual({ cpuPct: null, memUsed: 1024, memTotal: 2048 })
    const second = computeUsage(first.samples, {
      sandboxes: [
        { sandboxId: 'a', stats: stats(50, 100, 2048, 512) },
        { sandboxId: 'b', stats: stats(5, 10, 100, 100) },
      ],
    })
    expect(second.usage.get('a')).toEqual({ cpuPct: 50, memUsed: 1536, memTotal: 2048 })
    expect(second.usage.get('b')?.cpuPct).toBeNull()
  })
  it('drops sandboxes no longer reported and tolerates an empty response', () => {
    const r = computeUsage(new Map([['gone', stats(1, 1)]]), {})
    expect(r.usage.size).toBe(0)
    expect(r.samples.size).toBe(0)
  })
})
