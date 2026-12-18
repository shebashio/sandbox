import { describe, expect, it } from 'vitest'
import { amount, gibHoursOf, hoursOf, limit, memoryInUse, quotaForm, quotaSummary, usageFigures, validateQuota } from '../src/lib/tenants'

describe('usage numbers', () => {
  it('turns int64 strings into hours and GiB-hours', () => {
    expect(hoursOf('86400')).toBe(24)
    expect(hoursOf(undefined)).toBe(0)
    expect(gibHoursOf('176947200')).toBe(48) // 2 GiB for 24 h
    expect(gibHoursOf('garbage')).toBe(0)
  })

  it('formats totals compactly', () => {
    expect(amount(0)).toBe('0')
    expect(amount(-3)).toBe('0')
    expect(amount(Number.NaN)).toBe('0')
    expect(amount(0.04)).toBe('<0.1')
    expect(amount(2.25)).toBe('2.3')
    expect(amount(48)).toBe('48')
    expect(amount(999.4)).toBe('999')
    expect(amount(1234)).toBe('1.2k')
    expect(amount(45_678)).toBe('46k')
    expect(amount(3_400_000)).toBe('3.4M')
  })

  it('gives the three usage figures of the contract example', () => {
    expect(usageFigures({ runningSeconds: '86400', cpuSeconds: '172800', mibSeconds: '176947200' })).toEqual({
      hours: '24',
      cpuHours: '48',
      gibHours: '48',
    })
    expect(usageFigures(undefined)).toEqual({ hours: '0', cpuHours: '0', gibHours: '0' })
  })

  it('shows memory in use, 0 included', () => {
    expect(memoryInUse('2048')).toBe('2 GiB')
    expect(memoryInUse(undefined)).toBe('0 MiB')
  })
})

describe('quota display', () => {
  it('reads 0 or absent as no limit', () => {
    expect(limit(0)).toBe('no limit')
    expect(limit(undefined)).toBe('no limit')
    expect(limit('16384', (n) => `${n / 1024} GiB`)).toBe('16 GiB')
  })

  it('summarises a quota in two lines, or one when there is none', () => {
    expect(quotaSummary({ maxSandboxes: 5, maxRunning: 2, maxCpus: 8, maxMemoryMib: '16384' })).toEqual([
      'sandboxes 5 · running 2',
      'vCPUs 8 · memory 16 GiB',
    ])
    expect(quotaSummary({ maxRunning: 2 })).toEqual(['sandboxes no limit · running 2', 'vCPUs no limit · memory no limit'])
    expect(quotaSummary({})).toEqual(['no limit'])
    expect(quotaSummary(undefined)).toEqual(['no limit'])
  })
})

describe('quota form', () => {
  it('starts from the tenant quota, absent fields as 0', () => {
    expect(quotaForm({ maxRunning: 2, maxMemoryMib: '4096' })).toEqual({
      maxSandboxes: 0,
      maxRunning: 2,
      maxCpus: 0,
      maxMemoryMib: 4096,
    })
  })

  it('builds the PUT body: numbers, and memory as a string', () => {
    expect(validateQuota({ maxSandboxes: 5, maxRunning: '2', maxCpus: 0, maxMemoryMib: 16384 })).toEqual({
      ok: true,
      value: { maxSandboxes: 5, maxRunning: 2, maxCpus: 0, maxMemoryMib: '16384' },
    })
    const v = validateQuota({ maxSandboxes: ' 007 ', maxRunning: 0, maxCpus: 0, maxMemoryMib: '00512' })
    expect(v).toEqual({ ok: true, value: { maxSandboxes: 7, maxRunning: 0, maxCpus: 0, maxMemoryMib: '512' } })
  })

  it('refuses empty, negative, fractional and non-numeric values', () => {
    const v = validateQuota({ maxSandboxes: '', maxRunning: -1, maxCpus: 1.5, maxMemoryMib: '1e3' })
    expect(v.ok).toBe(false)
    if (v.ok) return
    expect(v.errors.maxSandboxes).toMatch(/0 is no limit/)
    expect(v.errors.maxRunning).toMatch(/whole number/)
    expect(v.errors.maxCpus).toMatch(/whole number/)
    expect(v.errors.maxMemoryMib).toMatch(/whole number/)
  })

  it('refuses values past what the fields hold', () => {
    const v = validateQuota({ maxSandboxes: 4_294_967_296, maxRunning: 0, maxCpus: 4_294_967_295, maxMemoryMib: '9007199254740992' })
    expect(v.ok).toBe(false)
    if (v.ok) return
    expect(Object.keys(v.errors).sort()).toEqual(['maxMemoryMib', 'maxSandboxes'])
  })
})
