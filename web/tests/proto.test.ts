import { describe, expect, it } from 'vitest'
import { big, bool, list, num, str, unixMillis, unixNanos, unixSeconds } from '../src/api/proto'
import type { Sandbox } from '../src/api/types'

describe('proto3 JSON helpers', () => {
  it('reads int64 strings as numbers', () => {
    expect(num('2147483648')).toBe(2147483648)
    expect(num(42)).toBe(42)
    expect(num('-5')).toBe(-5)
  })
  it('reads missing or malformed integers as 0', () => {
    expect(num(undefined)).toBe(0)
    expect(num(null)).toBe(0)
    expect(num('')).toBe(0)
    expect(num('abc')).toBe(0)
    expect(big(undefined)).toBe(0n)
    expect(big('nope')).toBe(0n)
  })
  it('keeps uint64 exact as BigInt', () => {
    expect(big('18446744073709551615')).toBe(18446744073709551615n)
  })
  it('defaults missing strings, bools and lists', () => {
    const s: Sandbox = {}
    expect(str(s.name)).toBe('')
    expect(bool(s.gitClone)).toBe(false)
    expect(list(s.ports)).toEqual([])
    expect(num(s.memoryMib)).toBe(0)
  })
  it('turns Unix times into dates, null when unset', () => {
    expect(unixSeconds('1700000000')?.toISOString()).toBe('2023-11-14T22:13:20.000Z')
    expect(unixMillis('1700000000123')?.getTime()).toBe(1700000000123)
    expect(unixNanos('1700000000123456789')?.getTime()).toBe(1700000000123)
    expect(unixSeconds(undefined)).toBeNull()
    expect(unixNanos('0')).toBeNull()
  })
})
