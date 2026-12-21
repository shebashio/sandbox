import { big, num } from '../api/proto'
import type { ProcessEvent } from '../api/types'
import { shellJoin, signalName } from './format'

export interface Ended {
  code: number
  signal: number
  durationMs: number
  /** It exec'd another program in the same process: no exit of its own. */
  replaced: boolean
}

export interface Run {
  kind: 'run'
  key: string
  sandbox: string
  bootId: string
  seq: bigint
  unixNanos: bigint
  pid: number
  ppid: number
  uid: number
  session: string
  sessionPid: number
  exe: string
  argv: readonly string[]
  cwd: string
  omittedArgs: number
  ended: Ended | null
}

export interface Lost {
  kind: 'lost'
  key: string
  sandbox: string
  unixNanos: bigint
  count: number
  reason: string
}

export type Item = Run | Lost

export function command(r: Run): string {
  let line = shellJoin(r.argv)
  if (!line) line = r.exe
  if (r.omittedArgs > 0) line += ` …(+${r.omittedArgs} args)`
  return line
}

export function sessionLabel(r: Run): string {
  return r.sessionPid === 0 ? r.session : `${r.session}:${r.sessionPid}`
}

/** `0`, `1`, `SIGKILL`, `exec`, or '' while still running. */
export function status(e: Ended | null): string {
  if (!e) return ''
  if (e.replaced) return 'exec'
  if (e.signal !== 0) return signalName(e.signal)
  return String(e.code)
}

// Docker probes for a missing rule with iptables -C. Match the operation,
// not an arbitrary argument (for example a rule comment containing "-C").
// As in the CLI, use argv[0] because exe can be xtables-legacy-multi.
function systemRuleCheck(r: Run): boolean {
  if (r.session !== 'system' || r.uid !== 0 || r.omittedArgs !== 0) return false
  const cmd = r.argv[0]?.split('/').pop()
  if (cmd !== 'iptables' && cmd !== 'ip6tables') return false
  for (let i = 1; i < r.argv.length; i++) {
    const arg = r.argv[i]
    if (arg === '-w' || arg === '--wait') {
      if (/^\d+$/.test(r.argv[i + 1] ?? '')) i++
    } else if (arg === '-t' || arg === '--table') i++
    else return (arg === '-C' || arg === '--check') && i + 1 < r.argv.length
  }
  return false
}

export function failed(r: Run): boolean {
  const end = r.ended
  if (!end || end.replaced) return false
  return end.signal !== 0 || (end.code !== 0 && !(end.code === 1 && systemRuleCheck(r)))
}

/** uid 0 is root; the agent user has the host user's uid, which the browser cannot know. */
export function userLabel(uid: number): string {
  return uid === 0 ? 'root' : `uid ${uid}`
}

/**
 * Folds the command monitor's exec/exit/lost events into one row per
 * program, as the terminal dashboard does: an exit closes its exec, a
 * second exec in one process ends the program it was, and an exit whose
 * exec is not held is dropped. Events seen twice (a replay) are ignored.
 */
export class ActivityFold {
  private list: Item[] = []
  private open = new Map<string, Run>()
  private pids = new Map<string, string>()
  private seen = new Set<string>()

  constructor(private readonly max = 2000) {}

  get items(): readonly Item[] {
    return this.list
  }

  clear(): void {
    this.list = []
    this.open.clear()
    this.pids.clear()
    this.seen.clear()
  }

  push(e: ProcessEvent): boolean {
    const sandbox = e.sandbox ?? ''
    const boot = e.bootId ?? ''
    const seq = big(e.seq)
    const id = `${sandbox}/${boot}/${seq}`
    if (this.seen.has(id)) return false
    this.seen.add(id)
    const when = big(e.unixNanos)
    if (e.exec) {
      const x = e.exec
      const pid = x.pid ?? 0
      const pidKey = `${sandbox}/${boot}/p${pid}`
      const prev = this.pids.get(pidKey)
      this.pids.set(pidKey, id)
      if (prev) {
        const r = this.open.get(prev)
        if (r) {
          this.open.delete(prev)
          const ms = when > r.unixNanos ? Number((when - r.unixNanos) / 1_000_000n) : 0
          r.ended = { code: 0, signal: 0, durationMs: ms, replaced: true }
        }
      }
      const run: Run = {
        kind: 'run',
        key: id,
        sandbox,
        bootId: boot,
        seq,
        unixNanos: when,
        pid,
        ppid: x.ppid ?? 0,
        uid: x.uid ?? 0,
        session: x.session ?? '',
        sessionPid: x.sessionPid ?? 0,
        exe: x.exe ?? '',
        argv: x.argv ?? [],
        cwd: x.cwd ?? '',
        omittedArgs: x.omittedArgs ?? 0,
        ended: null,
      }
      this.list.push(run)
      this.open.set(id, run)
    } else if (e.exit) {
      const x = e.exit
      const execId = `${sandbox}/${boot}/${big(x.execSeq)}`
      const r = this.open.get(execId)
      if (!r) return false
      this.open.delete(execId)
      const pidKey = `${sandbox}/${boot}/p${x.pid ?? 0}`
      if (this.pids.get(pidKey) === execId) this.pids.delete(pidKey)
      r.ended = { code: x.code ?? 0, signal: x.signal ?? 0, durationMs: num(x.durationMs), replaced: false }
    } else if (e.lost) {
      this.list.push({
        kind: 'lost',
        key: id,
        sandbox,
        unixNanos: when,
        count: num(e.lost.count),
        reason: e.lost.reason ?? '',
      })
    } else {
      return false
    }
    this.trim()
    return true
  }

  private trim(): void {
    const extra = this.list.length - this.max
    if (extra <= 0) return
    const dropped = this.list.splice(0, extra)
    for (const d of dropped) {
      if (d.kind === 'run') this.open.delete(d.key)
    }
  }
}
