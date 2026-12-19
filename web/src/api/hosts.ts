import { shallowRef } from 'vue'
import { request } from './client'
import { hostPath, validName, validTarget, type Target } from './target'

export interface Host extends Target { profile: string }
interface Registry { hosts: Host[]; profiles: string[] }

const path = '/api/v1/hosts'
export const registry = shallowRef<Registry>()
let pending: Promise<Registry> | undefined

export function loadHosts(): Promise<Registry> {
  return pending ??= request<Registry>('GET', path).then(data => {
    if (!Array.isArray(data.hosts) || !data.hosts.every(validTarget)
      || !Array.isArray(data.profiles) || !data.profiles.every(p => typeof p === 'string')) {
      throw new Error('Invalid host registry.')
    }
    registry.value = data
    return data
  }).finally(() => { pending = undefined })
}

export async function registerHost(name: string, profile: string) {
  const data = registry.value
  if (!validName(name)) throw new Error('Invalid host name.')
  if (!data?.profiles.includes(profile)) throw new Error('Choose an approved profile.')
  const host = await request<Host>('POST', path, { name, profile })
  if (!validTarget(host)) throw new Error('Invalid host registration.')
  registry.value = { ...data, hosts: [...data.hosts.filter(h => h.name !== host.name), host] }
}

export interface ProbeResult { ok: true; version: string; driver?: string }

export async function probeHost(host: Host) {
  const result = await request<ProbeResult>('POST', hostPath(host) + '/probe', {})
  if (result?.ok !== true || typeof result.version !== 'string' || !result.version.trim()
    || (result.driver !== undefined && typeof result.driver !== 'string')) {
    throw new Error('Invalid probe response.')
  }
  return result
}

export async function forgetHost(host: Host) {
  await request<void>('DELETE', hostPath(host))
  const data = registry.value
  if (data) registry.value = { ...data, hosts: data.hosts.filter(h => hostPath(h) !== hostPath(host)) }
}
