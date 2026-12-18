/** Bytes in binary units: `512 B`, `1.5 KiB`, `2.0 GiB`. */
export function bytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let i = 0
  let v = n
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return i === 0 ? `${v} B` : `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`
}

/** MiB as memory size: `2 GiB`, `512 MiB`. */
export function mib(n: number): string {
  if (n <= 0) return '—'
  return n >= 1024 && n % 1024 === 0 ? `${n / 1024} GiB` : n >= 1024 ? `${(n / 1024).toFixed(1)} GiB` : `${n} MiB`
}

/** `ls`-style duration from milliseconds: `850ms`, `3.2s`, `4m10s`, `2h5m`. */
export function duration(ms: number): string {
  if (ms < 1000) return `${Math.max(0, Math.round(ms))}ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)}s`
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)}m${Math.floor(ms / 1000) % 60}s`
  return `${Math.floor(ms / 3_600_000)}h${Math.floor(ms / 60_000) % 60}m`
}

/** Seconds as a short span: `45s`, `30m`, `2h`, `1h30m`, `3d`. */
export function span(secs: number): string {
  if (secs <= 0) return '—'
  if (secs < 60) return `${secs}s`
  if (secs < 3600) return `${Math.floor(secs / 60)}m`
  if (secs < 86_400) {
    const h = Math.floor(secs / 3600)
    const m = Math.floor(secs / 60) % 60
    return m ? `${h}h${m}m` : `${h}h`
  }
  return `${Math.floor(secs / 86_400)}d`
}

/** "3m ago", "in 5m", "just now". */
export function relative(when: Date, now: number = Date.now()): string {
  const diff = Math.round((now - when.getTime()) / 1000)
  const abs = Math.abs(diff)
  let text: string
  if (abs < 5) return 'just now'
  if (abs < 60) text = `${abs}s`
  else if (abs < 3600) text = `${Math.floor(abs / 60)}m`
  else if (abs < 86_400) text = `${Math.floor(abs / 3600)}h`
  else if (abs < 86_400 * 30) text = `${Math.floor(abs / 86_400)}d`
  else if (abs < 86_400 * 365) text = `${Math.floor(abs / (86_400 * 30))}mo`
  else text = `${Math.floor(abs / (86_400 * 365))}y`
  return diff >= 0 ? `${text} ago` : `in ${text}`
}

/** Age without "ago": `3m`, `2d`. */
export function age(when: Date | null, now: number = Date.now()): string {
  if (!when) return '—'
  const r = relative(when, now)
  return r === 'just now' ? 'now' : r.replace(/ ago$/, '').replace(/^in /, '')
}

const absFmt = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})

/** Full local date and time, for tooltips. */
export function absolute(when: Date | null): string {
  return when ? absFmt.format(when) : ''
}

const dayFmt = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' })

/** A calendar day, short: `Dec 18`. */
export function day(when: Date | null): string {
  return when ? dayFmt.format(when) : '—'
}

const clockFmt = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })

/** Local time of day, `14:03:22`. */
export function clock(when: Date | null): string {
  return when ? clockFmt.format(when) : '—'
}

export function percent(p: number | null | undefined): string {
  return p === null || p === undefined ? '—' : `${Math.round(p)}%`
}

export function orDash(s: string | null | undefined): string {
  return s ? s : '—'
}

/** POSIX shell quoting for display of argv. */
export function shellJoin(argv: readonly string[]): string {
  return argv
    .map((a) => (a === '' ? "''" : /^[A-Za-z0-9_@%+=:,./-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`))
    .join(' ')
}

const SIGNALS: Record<number, string> = {
  1: 'SIGHUP',
  2: 'SIGINT',
  3: 'SIGQUIT',
  6: 'SIGABRT',
  9: 'SIGKILL',
  11: 'SIGSEGV',
  13: 'SIGPIPE',
  15: 'SIGTERM',
}

export function signalName(sig: number): string {
  return SIGNALS[sig] ?? `signal ${sig}`
}
