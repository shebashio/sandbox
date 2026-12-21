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
  rememberHost(host)
}

function rememberHost(host: Host) {
  const data = registry.value
  if (data) registry.value = { ...data, hosts: [...data.hosts.filter(h => h.name !== host.name), host] }
}

export interface HostKey { fingerprint: string; algorithm: string }
export interface HostLogin {
  name: string
  address: string
  port: number
  user: string
  identity?: string
  fingerprint: string
}
export interface HostInspection {
  os: string
  arch: string
  kernel: string
  virtualization: boolean
  daemon: 'running' | 'stopped' | 'missing'
  canInstall: boolean
  issue?: string
}
interface Connection { host: Host; version: string; driver: string }

const nonempty = (value: unknown): value is string => typeof value === 'string' && !!value.trim()

// The controller accepts the same restricted names for users and key basenames.
export function validSshName(value: unknown): value is string {
  return typeof value === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$/.test(value)
}

export async function loadIdentities(signal?: AbortSignal) {
  const data = await request<{ identities: string[] }>('GET', path + '/identities', undefined, { signal })
  if (!Array.isArray(data?.identities) || !data.identities.every(validSshName)) {
    throw new Error('Invalid controller key list.')
  }
  return data.identities
}

export async function lookupAlias(alias: string, signal?: AbortSignal) {
  if (!validSshName(alias)) throw new Error('Enter a single SSH alias.')
  const entry = await request<{ address: string; port: number; user: string | null }>(
    'POST', path + '/lookup', { alias }, { signal },
  )
  if (!nonempty(entry?.address) || !Number.isInteger(entry.port) || entry.port < 1 || entry.port > 65535
    || (entry.user !== null && !validSshName(entry.user))) throw new Error('Invalid SSH config entry.')
  return entry
}

export async function scanHost(address: string, port: number, signal?: AbortSignal) {
  const key = await request<HostKey>('POST', path + '/scan', { address, port }, { signal })
  // OpenSSH displays a SHA-256 digest as 43 unpadded base64 characters.
  if (!nonempty(key?.algorithm) || !nonempty(key.fingerprint) || !/^SHA256:[A-Za-z0-9+/]{43}$/.test(key.fingerprint)) {
    throw new Error('The controller did not return a valid SHA256 host fingerprint.')
  }
  return key
}

export async function inspectHost(login: HostLogin, signal?: AbortSignal) {
  const data = await request<HostInspection>('POST', path + '/inspect', login, { signal })
  if (!nonempty(data?.os) || !nonempty(data.arch) || !nonempty(data.kernel)
    || typeof data.virtualization !== 'boolean' || typeof data.canInstall !== 'boolean'
    || !['running', 'stopped', 'missing'].includes(data.daemon)
    || (data.issue != null && typeof data.issue !== 'string')) {
    throw new Error('Invalid host inspection. Inspect the host again.')
  }
  return data
}

export async function connectHost(login: HostLogin, install: boolean) {
  const result = await request<Connection>('POST', path + '/connect', { ...login, install })
  if (!result?.host || !validTarget(result.host) || result.host.name !== login.name
    || !nonempty(result.host.profile) || !nonempty(result.version) || typeof result.driver !== 'string') {
    throw new Error('Could not verify the registration. Refresh the host list before trying again.')
  }
  rememberHost(result.host)
  return result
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
