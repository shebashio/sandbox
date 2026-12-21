import { describe, expect, it } from 'vitest'
import type { LogEntry, ProcessEvent } from '../src/api/types'
import { ActivityFold, command, failed, status } from '../src/lib/activity'
import { mergeEntries, ruleTarget } from '../src/lib/network'
import { unpublishSpec } from '../src/lib/ports'

describe('ruleTarget', () => {
  const e = (host: string, sni = ''): LogEntry => ({ host, sni })
  it('prefers the TLS name and normalises hosts', () => {
    expect(ruleTarget(e('1.2.3.4', 'API.Example.com.'))).toBe('api.example.com')
    expect(ruleTarget(e('github.com'))).toBe('github.com')
  })
  it('accepts addresses; IPv6 becomes a /128', () => {
    expect(ruleTarget(e('10.0.0.1'))).toBe('10.0.0.1')
    expect(ruleTarget(e('2001:db8::1'))).toBe('2001:db8::1/128')
  })
  it('refuses anything that is not one literal destination', () => {
    for (const bad of ['**', '*.example.com', '10.0.0.0/8', 'a.com,b.com', 'example.123', '', '-bad.com', 'a b']) {
      expect(ruleTarget(e(bad))).toBeNull()
    }
  })
})

describe('mergeEntries', () => {
  it('adds live hits to the matching row', () => {
    const rows = new Map<string, LogEntry>()
    const base: LogEntry = { sandboxId: 's', host: 'x.com', port: 443, count: '2', lastSeenMs: '10', firstSeenMs: '5' }
    mergeEntries(rows, [base])
    mergeEntries(rows, [{ ...base, count: '1', lastSeenMs: '20', firstSeenMs: '20' }])
    expect(rows.size).toBe(1)
    const r = [...rows.values()][0]!
    expect(r.count).toBe('3')
    expect(r.lastSeenMs).toBe('20')
    expect(r.firstSeenMs).toBe('5')
  })
})

describe('ActivityFold', () => {
  const exec = (seq: number, pid: number, argv: string[]): ProcessEvent => ({
    seq: String(seq),
    bootId: 'b',
    sandbox: 's',
    unixNanos: String(seq * 1_000_000_000),
    exec: { pid, argv, session: 'agent' },
  })
  it('keeps rule checks in history but filters routine system misses from failures', () => {
    const f = new ActivityFold()
    const event = exec(1, 10, ['/sbin/iptables', '--wait', '-t', 'nat', '-C', 'DOCKER'])
    f.push({ ...event, exec: { ...event.exec, exe: '/sbin/xtables-legacy-multi', session: 'system', uid: 0 } })
    f.push({ seq: '2', bootId: 'b', sandbox: 's', exit: { pid: 10, execSeq: '1', code: 1 } })
    const r = f.items[0]
    if (r?.kind !== 'run' || !r.ended) throw Error('expected a completed probe')
    expect(status(r.ended)).toBe('1')
    expect(failed(r)).toBe(false)
    expect(failed({ ...r, argv: ['ip6tables', '-w', '2', '--check', 'FORWARD'] })).toBe(false)
    expect(failed({ ...r, session: 'exec' })).toBe(true)
    expect(failed({ ...r, uid: 501 })).toBe(true)
    expect(failed({ ...r, omittedArgs: 1 })).toBe(true)
    expect(failed({ ...r, ended: { ...r.ended, code: 2 } })).toBe(true)
    expect(failed({ ...r, ended: { ...r.ended, signal: 9 } })).toBe(true)
    expect(failed({ ...r, argv: ['iptables', '-A', 'OUTPUT', '--comment', '-C', 'test'] })).toBe(true)
    expect(failed({ ...r, argv: ['git', '-C', '/tmp'] })).toBe(true)
  })

  it('joins exits to execs, marks re-execs and ignores replays', () => {
    const f = new ActivityFold()
    f.push(exec(1, 10, ['sh', '-c', 'echo hi']))
    f.push(exec(2, 10, ['echo', 'hi']))
    f.push({ seq: '3', bootId: 'b', sandbox: 's', exit: { pid: 10, execSeq: '2', code: 1, durationMs: '5' } })
    expect(f.push(exec(1, 10, ['sh', '-c', 'echo hi']))).toBe(false)
    const [a, b] = f.items
    expect(a?.kind === 'run' && status(a.ended)).toBe('exec')
    expect(b?.kind === 'run' && status(b.ended)).toBe('1')
    expect(a?.kind === 'run' && command(a)).toBe("sh -c 'echo hi'")
  })
})

describe('unpublishSpec', () => {
  it('names a fixed port alone, an unbound OS-picked one by address', () => {
    expect(unpublishSpec([], { hostIp: '127.0.0.1', hostPort: 8080, sandboxPort: 3000 }).spec).toBe('127.0.0.1:8080:3000')
    const p = { hostIp: '127.0.0.1', sandboxPort: 3000 }
    const r = unpublishSpec([p, { ...p }], p)
    expect(r.spec).toBe('127.0.0.1::3000')
    expect(r.removes).toHaveLength(2)
  })
})
