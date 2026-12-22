import { request } from './client'
import { invalidTarget, remote } from './target'

export interface Cluster { name: string; role: 'operator' | 'viewer' }
const states = ['creating', 'running', 'saving', 'saved', 'resuming', 'stopping', 'stopped', 'starting', 'removing', 'retained', 'restoring', 'failed'] as const
const templates = ['base', 'claude', 'codex', 'gemini'] as const
export type ClusterTemplate = typeof templates[number]
type GuestTemplate = ClusterTemplate | 'ubuntu-24.04'
type ClusterPolicy = 'deny-all' | 'agent-https'
export interface ClusterSandbox {
  id: string
  name: string
  template?: GuestTemplate
  policy?: ClusterPolicy
  saveMode?: 'disk' | 'ram'
  state: typeof states[number]
  createdAt: number
}
export interface Operation {
  id: string
  sandboxId: string
  action: string
  state: 'queued' | 'running' | 'succeeded' | 'failed'
  message: string
  createdAt: number
}
export interface Inventory {
  sandboxes: ClusterSandbox[]
  operations: Operation[]
  capacity: 2 | 3
  available?: number
  policy: ClusterPolicy
  saveMode?: 'disk'
  template: 'ubuntu-24.04'
  templates?: ClusterTemplate[]
  retention: 'workspace'
}
export interface ClusterEvent { at: number; kind: string; message: string }
export interface CommandResult { exitCode: number; output: string }
const lifecycle = ['start', 'save', 'resume', 'stop', 'remove', 'restore'] as const
export type Lifecycle = typeof lifecycle[number]
export type Change = { action: 'create'; name: string; template?: GuestTemplate } | { action: Lifecycle; id: string }

const base = '/api/v1/kubernetes'
export const validId = (value: string) => typeof value === 'string' && /^[0-9a-f]{32}$/.test(value)
export const validCluster = (name: string) => typeof name === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$/.test(name)
const timestamp = (n: number) => Number.isSafeInteger(n) && n >= 0 && n <= 253_402_300_799
const validTemplate = (t?: GuestTemplate) => t === undefined || t === 'ubuntu-24.04' || templates.includes(t)
export function agentTemplate(template?: GuestTemplate) {
  return template === 'claude' || template === 'codex' || template === 'gemini' ? template : undefined
}

function validTemplates(options?: ClusterTemplate[]) {
  return options === undefined || (Array.isArray(options) && options.includes('base')
    && options.every(t => templates.includes(t)) && new Set(options).size === options.length)
}

function validCapabilities({ capacity, available, policy, saveMode, sandboxes }: Inventory) {
  if (sandboxes.length > capacity) return false
  if (capacity === 2) {
    return policy === 'deny-all' && available === undefined && saveMode === undefined
      && sandboxes.every(s => s.policy === undefined && s.saveMode === undefined)
  }
  return capacity === 3 && policy === 'agent-https' && saveMode === 'disk'
    && available !== undefined && Number.isInteger(available) && available >= 0
    && available <= Math.min(2, capacity - sandboxes.length)
    && sandboxes.every(s => {
      if (s.policy === 'deny-all') return s.saveMode === 'disk' || s.saveMode === 'ram'
      return s.policy === 'agent-https' && s.saveMode === 'disk' && !!agentTemplate(s.template)
    })
}

export const validSandboxName = (name: string) => typeof name === 'string' && /^[a-z][a-z0-9-]{0,31}$/.test(name)
export const inProgress = (op: Operation) => op.state === 'queued' || op.state === 'running'
const argv = (command: string) => ['sh', '-lc', command]
export function commandError(command: string) {
  if (command.includes('\0')) return 'Commands cannot contain null characters.'
  if (new TextEncoder().encode(JSON.stringify(argv(command))).length > 8192) {
    return 'Shorten the command. Encoded arguments must fit in 8 KiB.'
  }
  return ''
}

function validOperation(op: Operation) {
  return validId(op?.id) && validId(op.sandboxId) && timestamp(op.createdAt)
    && ['create', ...lifecycle].includes(op.action) && typeof op.message === 'string'
    && ['queued', 'running', 'succeeded', 'failed'].includes(op.state)
}

function controllerOnly() {
  if (remote || invalidTarget) throw new Error('Open Kubernetes on the controller.')
}

// Allow the controller's 35-second transport deadline to produce its own error.
function bounded(signal: AbortSignal) {
  return AbortSignal.any([signal, AbortSignal.timeout(45_000)])
}

export async function discoverClusters(signal: AbortSignal) {
  controllerOnly()
  const data = await request<{ clusters: Cluster[] }>('GET', base, undefined, { signal: bounded(signal), cache: 'no-store' })
  if (!Array.isArray(data?.clusters) || !data.clusters.every(c =>
    validCluster(c?.name) && (c.role === 'operator' || c.role === 'viewer'))
    || new Set(data.clusters.map(c => c.name)).size !== data.clusters.length) {
    throw new Error('Invalid Kubernetes cluster directory.')
  }
  return data.clusters
}

// One client per authorized cluster. No host alias, SSH generation or arbitrary URL.
export function kubernetes(cluster: Cluster) {
  controllerOnly()
  if (!validCluster(cluster.name)) throw new Error('Invalid cluster name.')
  const path = base + '/' + encodeURIComponent(cluster.name)
  const post = <T>(body: object, signal: AbortSignal) => request<T>('POST', path, body, { signal: bounded(signal) })
  function operator() {
    if (cluster.role !== 'operator') throw new Error('Operator access required.')
  }
  return {
    async list(signal: AbortSignal) {
      const data = await post<Inventory>({ action: 'list' }, signal)
      if (!Array.isArray(data?.sandboxes) || !data.sandboxes.every(s => validId(s?.id)
        && validSandboxName(s.name) && validTemplate(s.template) && states.includes(s.state) && timestamp(s.createdAt))
        || new Set(data.sandboxes.map(s => s.id)).size !== data.sandboxes.length
        || new Set(data.sandboxes.map(s => s.name)).size !== data.sandboxes.length
        || !Array.isArray(data.operations) || !data.operations.every(validOperation)
        || new Set(data.operations.map(op => op.id)).size !== data.operations.length
        || !validCapabilities(data)
        || data.template !== 'ubuntu-24.04' || !validTemplates(data.templates) || data.retention !== 'workspace') {
        throw new Error('Invalid Kubernetes sandbox inventory.')
      }
      return data
    },
    async operation(id: string, signal: AbortSignal) {
      if (!validId(id)) throw new Error('Invalid operation ID.')
      const op = await post<Operation>({ action: 'operation', id }, signal)
      if (!validOperation(op) || op.id !== id) throw new Error('Unexpected operation status.')
      return op
    },
    async change(change: Change, requestId: string, signal: AbortSignal) {
      operator()
      if (!validId(requestId) || (change.action === 'create'
        ? !validSandboxName(change.name) || !validTemplate(change.template)
        : !lifecycle.includes(change.action) || !validId(change.id))) {
        throw new Error('Invalid sandbox request.')
      }
      const op = await post<Operation>({ ...change, requestId }, signal)
      if (!validOperation(op) || op.action !== change.action
        || (change.action !== 'create' && op.sandboxId !== change.id)) {
        throw new Error('Could not verify the submitted operation.')
      }
      return op
    },
    async events(id: string, signal: AbortSignal) {
      if (!validId(id)) throw new Error('Invalid sandbox ID.')
      const data = await post<{ events: ClusterEvent[] }>({ action: 'events', id }, signal)
      if (!Array.isArray(data?.events) || !data.events.every(e =>
        timestamp(e?.at) && typeof e.kind === 'string' && typeof e.message === 'string')) {
        throw new Error('Invalid event history.')
      }
      return data.events
    },
    terminal(id: string) {
      operator()
      if (!validId(id)) throw new Error('Invalid sandbox ID.')
      const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
      return new WebSocket(`${scheme}//${window.location.host}${path}/terminal/${id}`)
    },
    async exec(id: string, command: string, signal: AbortSignal) {
      operator()
      if (!validId(id) || !command.trim() || commandError(command)) throw new Error('Invalid command.')
      const result = await post<CommandResult>({ action: 'exec', id, argv: argv(command) }, signal)
      if (!Number.isSafeInteger(result?.exitCode) || typeof result.output !== 'string') {
        throw new Error('Invalid command result.')
      }
      return result
    },
  }
}

export function newRequestId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('')
}
