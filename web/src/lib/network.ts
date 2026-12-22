import { num } from '../api/proto'
import type { LogEntry } from '../api/types'

/** One row of the network log, as sbxd groups them: sandbox, verdict, host, port, rule id, reason. */
export function logKey(e: LogEntry): string {
  return JSON.stringify([e.sandboxId ?? '', !!e.allowed, e.host ?? '', e.port ?? 0, e.ruleId ?? '', e.reason ?? ''])
}

/** What a row is about: the TLS name when the guest sent one, else the host it reached. */
export function target(e: LogEntry): string {
  return e.sni ? e.sni : (e.host ?? '')
}

export function displayHost(e: LogEntry): string {
  return e.host || (e.reason === 'Destination redacted' ? e.reason : 'Destination unavailable (legacy gateway)')
}

export function destination(e: LogEntry): string {
  if (!e.host) return displayHost(e)
  const t = target(e)
  return e.port ? `${t}:${e.port}` : `${t} (dns)`
}

function addInt(a: string | undefined, b: string | undefined): string {
  return String(num(a) + num(b))
}

/** Adds a live event (count 1) or aggregate to a row's totals. */
export function accumulate(row: LogEntry, e: LogEntry): LogEntry {
  const firsts = [num(row.firstSeenMs), num(e.firstSeenMs)].filter((n) => n > 0)
  const out: LogEntry = {
    ...row,
    count: addInt(row.count, e.count),
    bytesUp: addInt(row.bytesUp, e.bytesUp),
    bytesDown: addInt(row.bytesDown, e.bytesDown),
    durationMs: addInt(row.durationMs, e.durationMs),
    firstSeenMs: String(firsts.length ? Math.min(...firsts) : 0),
    lastSeenMs: String(Math.max(num(row.lastSeenMs), num(e.lastSeenMs))),
  }
  if (e.sni) out.sni = e.sni
  if (e.rule) out.rule = e.rule
  if (e.sandboxName) out.sandboxName = e.sandboxName
  const secrets = new Set([...(row.secrets ?? []), ...(e.secrets ?? [])])
  if (secrets.size) out.secrets = [...secrets]
  return out
}

/** Merges entries into a map of rows, keeping at most `max` (the stalest go first). */
export function mergeEntries(rows: Map<string, LogEntry>, entries: readonly LogEntry[], max = 4096): void {
  for (const e of entries) {
    const k = logKey(e)
    const row = rows.get(k)
    rows.set(k, row ? accumulate(row, e) : e)
  }
  if (rows.size <= max) return
  const byAge = [...rows.entries()].sort((a, b) => num(a[1].lastSeenMs) - num(b[1].lastSeenMs))
  for (const [k] of byAge.slice(0, rows.size - max)) rows.delete(k)
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/
const LABEL = /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/

const PUBLIC_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
const RESERVED_SUFFIX = /\.(?:localhost|local|internal|lan|home|corp|private|svc|cluster|arpa|onion|alt|invalid|test|example)$/

/**
 * A denied DNS lookup can be the only record before an HTTPS connection.
 * Use the exact displayed DNS name. Never broaden or normalize guest input.
 * The controller must also verify the addresses behind that name.
 */
export function clusterRuleTarget(e: LogEntry): string | null {
  if (!e.host || (e.port !== undefined && e.port !== 0 && e.port !== 443)) return null
  const name = target(e)
  if (typeof name !== 'string' || name.length > 128 || RESERVED_SUFFIX.test(name)) return null
  const labels = name.split('.')
  if (labels.length < 2 || !labels.every(label => PUBLIC_LABEL.test(label))) return null
  if (labels.includes('metadata') || /^(?:[0-9]+|0x[0-9a-f]+)$/.test(labels.at(-1)!)) return null
  return name
}

function ipv6(s: string): string | null {
  // URL's parser validates and canonicalises IPv6 literals.
  if (!s.includes(':')) return null
  try {
    const h = new URL(`http://[${s}]/`).hostname
    return h.slice(1, -1)
  } catch {
    return null
  }
}

/**
 * The one literal destination an "Allow host" / "Block host" rule may
 * name, as the terminal dashboard derives it: the TLS name, else the host,
 * normalised; an IPv6 address becomes a /128. null for anything that is
 * not a plain host name or address: these strings come from the guest, and
 * a rule resource can be a pattern (`*.x`, `**`, a CIDR) or a list.
 */
export function ruleTarget(e: LogEntry): string | null {
  const raw = target(e)
  if (!raw) return null
  const bare = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw
  if (IPV4.test(bare)) return bare
  const v6 = ipv6(bare)
  if (v6) return `${v6}/128`
  const h = (raw.endsWith('.') ? raw.slice(0, -1) : raw).toLowerCase()
  if (!h || h.length > 253) return null
  const labels = h.split('.')
  if (!labels.every((l) => LABEL.test(l))) return null
  if (/^\d+$/.test(labels[labels.length - 1] ?? '')) return null
  return h
}
