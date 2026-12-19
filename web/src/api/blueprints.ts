import { request } from './client'

export interface Blueprint {
  name: string
  template: string
  cpus: number
  memoryMib: number
  policy: string
  idleStop: string
  gitClone: boolean
}

const path = '/api/v1/blueprints'
export const listBlueprints = () => request<Blueprint[]>('GET', path)
export const saveBlueprint = (b: Blueprint) => request<Blueprint>('POST', path, b)
export const deleteBlueprint = (name: string) => request<void>('DELETE', path + '/' + encodeURIComponent(name))

const identifier = /^[a-z0-9][a-z0-9-]{0,31}$/
export const memoryOptions = [0, 2048, 4096, 8192, 16384]

function validIdle(s: string) {
  if (!s || s === 'off') return true
  const m = /^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/.exec(s)
  if (!m || s.length > 32) return false
  const seconds = Number(m[1] || 0) * 86400 + Number(m[2] || 0) * 3600 + Number(m[3] || 0) * 60 + Number(m[4] || 0)
  return seconds >= 60 && seconds <= 2592000
}

export function parseBlueprint(text: string): Blueprint {
  if (new TextEncoder().encode(text).length > 4096) throw Error('Blueprint exceeds 4 KiB.')
  let raw
  try { raw = JSON.parse(text) } catch { throw Error('Invalid blueprint JSON.') }
  const defaults = { cpus: 0, memoryMib: 0, policy: '', idleStop: '', gitClone: false }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw) ||
      Object.keys(raw).some(k => !['name', 'template', ...Object.keys(defaults)].includes(k))) {
    throw Error('Unsupported blueprint fields.')
  }
  const b: Blueprint = { ...defaults, ...raw }
  if (typeof b.name !== 'string' || !identifier.test(b.name)) throw Error('Use 1–32 lowercase letters, digits or dashes. Start with a letter or digit.')
  if (!['base', 'claude', 'codex', 'gemini'].includes(b.template) ||
      !Number.isInteger(b.cpus) || b.cpus < 0 || b.cpus > 64 || !memoryOptions.includes(b.memoryMib) ||
      typeof b.gitClone !== 'boolean' || typeof b.policy !== 'string' || (b.policy && !identifier.test(b.policy)) ||
      typeof b.idleStop !== 'string' || !validIdle(b.idleStop)) {
    throw Error('Check template, resources, policy, clone setting and idle period (1m–30d or off).')
  }
  return b
}

export function downloadBlueprint(b: Blueprint) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([JSON.stringify(b, null, 2)], { type: 'application/json' }))
  a.download = b.name + '.json'
  a.click()
  setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}
