import type { PublishedPort } from '../api/types'

export function portLabel(p: PublishedPort): string {
  const host = p.hostPort || p.boundPort
  const ip = p.hostIp || '127.0.0.1'
  return `${ip}:${host ? host : '*'} → ${p.sandboxPort ?? 0}`
}

/**
 * The spec that unpublishes exactly `p`, and the ports that spec takes
 * away. A fixed (or bound) host port names `p` alone; an OS-picked port
 * not bound now can only be named by its address and sandbox port.
 */
export function unpublishSpec(all: readonly PublishedPort[], p: PublishedPort): { spec: string; removes: string[] } {
  const ip = p.hostIp ?? ''
  const host = p.hostPort || p.boundPort || 0
  if (host) return { spec: `${ip}:${host}:${p.sandboxPort ?? 0}`, removes: [portLabel(p)] }
  const removes = all.filter((o) => (o.hostIp ?? '') === ip && o.sandboxPort === p.sandboxPort).map(portLabel)
  return { spec: `${ip}::${p.sandboxPort ?? 0}`, removes }
}
