// Display and validation helpers for the hosted admin page. The API's
// 64-bit numbers arrive as strings; they are parsed here for display only.

import { num } from '../api/proto'
import type { Int64, Quota, QuotaRequest, TenantUsage } from '../api/types'
import { mib } from './format'

const HOUR = 3600
const MIB_PER_GIB = 1024

/** Seconds of running as hours. */
export function hoursOf(seconds: Int64 | number | undefined): number {
  return num(seconds) / HOUR
}

/** MiB-seconds as GiB-hours. */
export function gibHoursOf(mibSeconds: Int64 | number | undefined): number {
  return num(mibSeconds) / (MIB_PER_GIB * HOUR)
}

/** A usage total, short: `0`, `<0.1`, `2.5`, `48`, `1.2k`, `3.4M`. */
export function amount(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0'
  if (n < 0.1) return '<0.1'
  if (n < 10) return n.toFixed(1)
  if (n < 1000) return String(Math.round(n))
  if (n < 1_000_000) return `${(n / 1000).toFixed(n < 10_000 ? 1 : 0)}k`
  return `${(n / 1_000_000).toFixed(1)}M`
}

/** The three usage figures of a tenant, ready to show. */
export function usageFigures(u: TenantUsage | undefined): { hours: string; cpuHours: string; gibHours: string } {
  return {
    hours: amount(hoursOf(u?.runningSeconds)),
    cpuHours: amount(hoursOf(u?.cpuSeconds)),
    gibHours: amount(gibHoursOf(u?.mibSeconds)),
  }
}

/** Memory in use, where 0 is a figure rather than "none": `0 MiB`, `2 GiB`. */
export function memoryInUse(mibs: Int64 | number | undefined): string {
  const v = num(mibs)
  return v > 0 ? mib(v) : '0 MiB'
}

export const NO_LIMIT = 'no limit'

/** One quota limit: 0 (or absent) is no limit. */
export function limit(n: Int64 | number | undefined, fmt: (n: number) => string = String): string {
  const v = num(n)
  return v > 0 ? fmt(v) : NO_LIMIT
}

/** A quota, compact: `no limit` when it has none, else each limit by name. */
export function quotaSummary(q: Quota | undefined): string[] {
  if (!q || (num(q.maxSandboxes) === 0 && num(q.maxRunning) === 0 && num(q.maxCpus) === 0 && num(q.maxMemoryMib) === 0)) {
    return [NO_LIMIT]
  }
  return [
    `sandboxes ${limit(q.maxSandboxes)} · running ${limit(q.maxRunning)}`,
    `vCPUs ${limit(q.maxCpus)} · memory ${limit(q.maxMemoryMib, mib)}`,
  ]
}

// ---- Quota form ---------------------------------------------------------------

export type QuotaField = keyof QuotaRequest

export const QUOTA_FIELDS: readonly QuotaField[] = ['maxSandboxes', 'maxRunning', 'maxCpus', 'maxMemoryMib']

/** What the form's inputs hold: `<input type=number>` gives a number, or '' when empty. */
export type QuotaForm = Record<QuotaField, string | number>

/** The largest value each field takes: uint32 for counts; memory stays exact in a JS number. */
const MAX: Record<QuotaField, number> = {
  maxSandboxes: 4_294_967_295,
  maxRunning: 4_294_967_295,
  maxCpus: 4_294_967_295,
  maxMemoryMib: Number.MAX_SAFE_INTEGER,
}

/** The form's starting values from a tenant's quota (absent is 0). */
export function quotaForm(q: Quota | undefined): QuotaForm {
  return {
    maxSandboxes: num(q?.maxSandboxes),
    maxRunning: num(q?.maxRunning),
    maxCpus: num(q?.maxCpus),
    maxMemoryMib: num(q?.maxMemoryMib),
  }
}

export type QuotaValidation =
  | { ok: true; value: QuotaRequest }
  | { ok: false; errors: Partial<Record<QuotaField, string>> }

/**
 * Checks every field is a whole number from 0 up, and builds the PUT body:
 * counts as numbers, `maxMemoryMib` as a decimal string (proto3 JSON int64).
 */
export function validateQuota(form: QuotaForm): QuotaValidation {
  const errors: Partial<Record<QuotaField, string>> = {}
  const parsed = {} as Record<QuotaField, number>
  for (const f of QUOTA_FIELDS) {
    const raw = String(form[f]).trim()
    if (raw === '') errors[f] = 'Enter a number; 0 is no limit.'
    else if (!/^\d+$/.test(raw)) errors[f] = 'A whole number, 0 or more.'
    else if (Number(raw) > MAX[f]) errors[f] = `At most ${MAX[f]}.`
    else parsed[f] = Number(raw)
  }
  if (Object.keys(errors).length) return { ok: false, errors }
  return {
    ok: true,
    value: {
      maxSandboxes: parsed.maxSandboxes,
      maxRunning: parsed.maxRunning,
      maxCpus: parsed.maxCpus,
      maxMemoryMib: String(parsed.maxMemoryMib),
    },
  }
}
