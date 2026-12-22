export interface Target {
  name: string
  generation: string
}

export function validName(name: string): boolean {
  return typeof name === 'string' && name !== 'local' && /^[a-z][a-z0-9-]{0,31}$/.test(name)
}

export function validTarget(host: Target): boolean {
  return validName(host.name) && typeof host.generation === 'string' && /^[a-f0-9]{32}$/.test(host.generation)
}

export function parseTarget(path: string): Target | null | 'invalid' {
  let decoded: string
  try { decoded = decodeURIComponent(path) } catch { return 'invalid' }
  if (!/^\/+fleet(?:[\\/]|$)/i.test(decoded)) return null
  const [, prefix, name, generation] = path.split('/')
  if (prefix !== 'fleet' || !name || !generation || !validTarget({ name, generation })) return 'invalid'
  return { name, generation }
}

// Fixed for this document. Switching hosts always loads a new document.
const parsed = parseTarget(window.location.pathname)
export const invalidTarget = parsed === 'invalid'
export const remote = parsed && parsed !== 'invalid' ? parsed : null

export function fleetBase(host: Target): string {
  if (!validTarget(host)) throw new Error('Invalid host registration.')
  return `/fleet/${host.name}/${host.generation}/`
}

export function hostPath(host: Target): string {
  if (!validTarget(host)) throw new Error('Invalid host registration.')
  return `/api/v1/hosts/${host.name}/${host.generation}`
}

export function unavailable(path: string): boolean {
  return !!remote && ['/hosts', '/inventory', '/kubernetes', '/hooks', '/audit', '/secrets', '/admin'].includes(path)
}

export function scoped(path: string): string {
  if (invalidTarget) throw new Error('Invalid fleet address.')
  return remote ? path.replace(/^\/api\/v1\/(?=rpc\/|stream\/|terminal\/|creations(?:[/?]|$))/, hostPath(remote) + '/') : path
}
