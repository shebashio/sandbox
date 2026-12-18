// Readers for proto3 JSON: every field may be missing (it was at its
// default), and 64-bit integers are decimal strings.

/**
 * A proto3 JSON integer as a number. int64/uint64 arrive as strings,
 * 32-bit ones as numbers; a missing or malformed value is 0. Values past
 * 2^53 lose precision, which is fine for display.
 */
export function num(v: string | number | null | undefined): number {
  if (v === undefined || v === null || v === '') return 0
  const n = typeof v === 'number' ? v : Number(v)
  return Number.isFinite(n) ? n : 0
}

/** A proto3 JSON integer as an exact BigInt (for counters you subtract). */
export function big(v: string | number | null | undefined): bigint {
  if (v === undefined || v === null || v === '') return 0n
  try {
    return BigInt(typeof v === 'number' ? Math.trunc(v) : v.trim())
  } catch {
    return 0n
  }
}

export function str(v: string | null | undefined): string {
  return v ?? ''
}

export function bool(v: boolean | null | undefined): boolean {
  return v ?? false
}

export function list<T>(v: readonly T[] | null | undefined): readonly T[] {
  return v ?? []
}

/** Unix seconds (int64 string) to a Date, or null when unset. */
export function unixSeconds(v: string | number | undefined): Date | null {
  const n = num(v)
  return n > 0 ? new Date(n * 1000) : null
}

/** Unix milliseconds (int64 string) to a Date, or null when unset. */
export function unixMillis(v: string | number | undefined): Date | null {
  const n = num(v)
  return n > 0 ? new Date(n) : null
}

/** Unix nanoseconds (int64 string) to a Date, or null when unset. */
export function unixNanos(v: string | number | undefined): Date | null {
  const b = big(v)
  return b > 0n ? new Date(Number(b / 1_000_000n)) : null
}
