import { computed, onScopeDispose, ref, shallowRef } from 'vue'
import { ApiError, errorMessage } from '../api/client'
import {
  agentTemplate, inProgress, kubernetes, newRequestId, type Change, type Cluster, type ClusterSandbox, type Inventory, type Operation, type Lifecycle,
} from '../api/kubernetes'
import type { IconName } from '../components/icons'
import { confirm } from './useConfirm'

const pauseNotice = 'RAM stays allocated. A node failure can lose the paused session.'
export const providerNotice = 'By default, HTTPS is limited to explicitly listed provider hosts. Operators can override individual hosts in Network. SBX supplies no provider credentials. Sign in with the vendor CLI inside the sandbox.'
export const diskRetention = 'The encrypted system disk and /workspace persist across Stop and Start.'

export function saveLabel(guest: ClusterSandbox) {
  return guest.saveMode === 'disk' ? 'Disk save' : guest.saveMode === 'ram' ? 'Legacy RAM' : ''
}

export function upgradeNotice(guest: ClusterSandbox) {
  const next = guest.state === 'stopped' ? 'Start' : guest.state === 'saved' ? 'Resume, then Stop and Start' : 'Stop and Start'
  return `${next} to upgrade to disk saves${agentTemplate(guest.template) ? ' and provider HTTPS' : ''}.`
}

export const actions: Record<Lifecycle, { label: string; icon: IconName; message: string; from: ClusterSandbox['state'][] }> = {
  start: { label: 'Start', icon: 'play', from: ['stopped'], message: 'Boot a fresh root disk with the encrypted /workspace attached.' },
  save: { label: 'Save', icon: 'pause', from: ['running'], message: 'Disconnect all terminals first. Save syncs the filesystem and pauses the VM in memory. ' + pauseNotice + ' This does not create a durable checkpoint.' },
  resume: { label: 'Resume', icon: 'play', from: ['saved'], message: 'Continue the paused VM and its processes from RAM without a cold boot.' },
  stop: { label: 'Stop', icon: 'stop', from: ['running', 'failed'], message: 'Stopping ends running processes and discards all changes outside /workspace. Only the encrypted workspace survives a cold start.' },
  remove: { label: 'Remove', icon: 'trash', from: ['stopped'], message: 'Remove the stopped sandbox and retain its encrypted /workspace. The workspace keeps its allocation and can be restored later.' },
  restore: { label: 'Restore', icon: 'restore', from: ['retained'], message: 'Restore the encrypted /workspace to a stopped sandbox. Start it separately when you are ready.' },
}

const diskMessages: Partial<Record<Lifecycle, string>> = {
  start: 'Cold boot from the existing encrypted system disk with /workspace attached.',
  save: 'Save closes terminals first, checkpoints the VM and its processes to disk, then releases compute. The encrypted system disk and /workspace stay allocated.',
  resume: 'Allocate compute and resume processes from the encrypted disk checkpoint without a cold boot.',
  stop: 'Stop ends running processes and releases compute. ' + diskRetention,
  remove: 'Remove the stopped sandbox and retain only the encrypted /workspace. The workspace keeps its allocation and can be restored later.',
}

function actionMessage(action: Lifecycle, guest: ClusterSandbox) {
  const message = actions[action].message
  if (guest.saveMode === 'disk') return diskMessages[action] ?? message
  if (guest.saveMode === 'ram') {
    if (action === 'start') return 'Boot a fresh system disk with the encrypted /workspace attached. ' + upgradeNotice(guest)
    if (action === 'stop') return message + ' ' + upgradeNotice(guest)
    if (action === 'resume') return message + ' This legacy session stays offline.'
  }
  return message
}

export function clusterStatus(guest: ClusterSandbox, op?: Operation) {
  const disk = guest.saveMode === 'disk'
  if (op && inProgress(op)) {
    const resuming = op.action === 'resume' || (op.action === 'start' && ['saved', 'resuming'].includes(guest.state))
    const stage = resuming ? (disk ? 'Resuming from disk' : 'Resuming from RAM')
      : op.action === 'save' ? (disk ? 'Saving to disk' : 'Saving in RAM')
      : ['start', 'create'].includes(op.action) ? 'Cold boot' : op.action
    return stage + ' · ' + (op.message || op.state)
  }
  const error = op?.state === 'failed' ? op.message || 'Operation failed. Check events.' : ''
  if (guest.state === 'saved') return (error ? error + ' ' : '') + (disk
    ? 'Saved to disk. Compute released. The system disk and /workspace remain encrypted.'
    : 'Paused in memory. ' + pauseNotice)
  if (guest.state === 'saving') return disk ? 'Saving processes to disk…' : 'Syncing files and pausing in RAM…'
  if (guest.state === 'resuming') return disk ? 'Resuming processes from disk…' : 'Resuming processes from RAM…'
  if (guest.state === 'retained') return 'Encrypted /workspace retained. Restore to return to a stopped sandbox.'
  if (error) return error
  if (guest.state === 'running' && op?.state === 'succeeded' && ['create', 'start', 'resume'].includes(op.action)) {
    return op.message || 'Running'
  }
  return disk ? diskRetention : 'Only /workspace persists across stops'
}

interface Submission { change: Change; requestId: string }

/** Scoped to one mounted cluster, role and principal. Only retry reads automatically. */
export function useClusterWorkspace(cluster: Cluster, reauthorize: () => void, unverified: () => boolean) {
  const api = kubernetes(cluster)
  const inventory = shallowRef<Inventory>()
  const selectedId = ref('')
  const sandboxes = computed(() => inventory.value?.sandboxes ?? [])
  const selected = computed(() => sandboxes.value.find(s => s.id === selectedId.value))
  const tracked = shallowRef<Operation>()
  const operations = computed(() => {
    const latest = tracked.value
    const history = inventory.value?.operations ?? []
    const all = latest ? [latest, ...history.filter(op => op.id !== latest.id)] : [...history]
    return all.sort((a, b) => Number(inProgress(b)) - Number(inProgress(a)) || b.createdAt - a.createdAt)
  })
  const refreshing = ref(false)
  const failure = ref('')
  const submitting = ref(false)
  const submitError = ref('')
  const uncertain = shallowRef<Submission>()
  const lifetime = new AbortController()
  let reader: AbortController | undefined
  let timer: number | undefined
  let failures = 0

  function accessChanged(error: unknown) {
    if (error instanceof ApiError && [403, 404].includes(error.status)) reauthorize()
  }

  function schedule() {
    window.clearTimeout(timer)
    if (lifetime.signal.aborted || document.hidden) return
    const moving = operations.value.some(inProgress) || sandboxes.value.some(s =>
      !['running', 'saved', 'stopped', 'retained', 'failed'].includes(s.state))
    const delay = failures ? Math.min(30_000, 1000 * 2 ** Math.min(failures, 5)) : moving ? 2000 : 15_000
    timer = window.setTimeout(refresh, delay)
  }

  async function refresh() {
    if (reader || submitting.value || lifetime.signal.aborted) return
    window.clearTimeout(timer)
    const abort = new AbortController()
    reader = abort
    refreshing.value = true
    try {
      // List rediscovers existing jobs after navigation, reload or a dropped connection.
      // Poll the specific ID as well, even when it has rolled out of recent history.
      let current = tracked.value
      if (current && inProgress(current)) {
        try {
          const op = await api.operation(current.id, abort.signal)
          if (abort.signal.aborted) return
          if (op.sandboxId !== current.sandboxId || op.action !== current.action) {
            throw new Error('Operation target changed.')
          }
          current = op
        } catch (e) {
          // An expired operation must not prevent inventory recovery.
          if (!(e instanceof ApiError && e.status === 404)) throw e
          current = undefined
        }
      }
      const data = await api.list(abort.signal)
      if (abort.signal.aborted) return
      inventory.value = data
      const listed = data.operations.find(op => op.id === current?.id)
      // Publish job and sandbox state together. Never regress a completed job
      // if the list response still shows it as running.
      if (listed && current && inProgress(current)) current = listed
      tracked.value = current && (!listed || inProgress(listed)) ? current : data.operations.find(inProgress)
      if (!selectedId.value) {
        selectedId.value = tracked.value?.sandboxId ?? data.sandboxes[0]?.id ?? ''
      }
      failures = 0
      failure.value = ''
    } catch (error) {
      if (abort.signal.aborted) return
      failures++
      failure.value = errorMessage(error)
      accessChanged(error)
    } finally {
      if (reader === abort) {
        reader = undefined
        refreshing.value = false
        schedule()
      }
    }
  }

  async function submit(change: Change, requestId = newRequestId()) {
    if (submitting.value || lifetime.signal.aborted || cluster.role !== 'operator') return
    reader?.abort()
    reader = undefined
    refreshing.value = false
    submitting.value = true
    submitError.value = ''
    uncertain.value = undefined
    try {
      const op = await api.change(change, requestId, lifetime.signal)
      if (lifetime.signal.aborted) return
      selectedId.value = op.sandboxId
      tracked.value = op
      return op
    } catch (error) {
      if (lifetime.signal.aborted) return
      submitError.value = errorMessage(error)
      // A missing or malformed acknowledgment doesn't mean the request wasn't accepted.
      if (!(error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408)) {
        uncertain.value = { change, requestId }
      }
      accessChanged(error)
    } finally {
      submitting.value = false
      void refresh()
    }
  }

  function resume() {
    if (document.hidden) window.clearTimeout(timer)
    else void refresh()
  }
  void refresh()
  window.addEventListener('online', resume)
  document.addEventListener('visibilitychange', resume)
  onScopeDispose(() => {
    lifetime.abort()
    reader?.abort()
    window.clearTimeout(timer)
    window.removeEventListener('online', resume)
    document.removeEventListener('visibilitychange', resume)
  })
  const operator = cluster.role === 'operator'
  const unavailable = computed(() => !operator || unverified() || !!failure.value || submitting.value)
  const locked = computed(() => unavailable.value || !!uncertain.value)
  // Availability is capped by unused allocations. It only gates creation,
  // since Start and Resume reuse the guest's existing allocation.
  const full = computed(() => {
    const data = inventory.value
    return !!data && (data.available === 0 || data.sandboxes.length >= data.capacity)
  })
  const capacityLabel = computed(() => {
    const data = inventory.value
    if (!data) return ''
    const allocated = `${data.sandboxes.length}/${data.capacity} allocated`
    if (data.available === undefined) return allocated
    return allocated + ' · ' + (data.sandboxes.length === data.capacity
      ? 'No allocations left' : `${data.available} compute slot${data.available === 1 ? '' : 's'} available for creation`)
  })
  const pending = (id: string) => operations.value.find(op => op.sandboxId === id && inProgress(op))
  // P1 inventories predate both template metadata and interactive sessions.
  const supportsLive = (guest: ClusterSandbox) => !!(inventory.value?.templates || guest.template || guest.saveMode)
  function availableActions(guest: ClusterSandbox): Lifecycle[] {
    if (guest.saveMode === 'disk' && guest.state === 'failed') {
      const previous = operations.value.find(op => op.sandboxId === guest.id)
      if (previous?.state === 'failed' && previous.message.startsWith('Retry Resume')) return ['resume']
    }
    return (Object.keys(actions) as Lifecycle[]).filter(a =>
      actions[a].from.includes(guest.state) && (a !== 'save' || supportsLive(guest)))
  }

  async function change(action: Lifecycle, id: string, blocked = () => false, disconnect?: () => void) {
    const sandbox = sandboxes.value.find(s => s.id === id)
    const { label } = actions[action]
    if (!sandbox || locked.value || pending(id) || blocked() || !availableActions(sandbox).includes(action)) return
    const accepted = await confirm({
      title: `${label} ${sandbox.name}?`, message: actionMessage(action, sandbox), detail: `${cluster.name} / ${id}`,
      confirmLabel: label, danger: action === 'stop' || action === 'remove',
    })
    const current = sandboxes.value.find(s => s.id === id)
    if (!accepted || current?.state !== sandbox.state || current.name !== sandbox.name
      || current.saveMode !== sandbox.saveMode || current.policy !== sandbox.policy || current.template !== sandbox.template
      || !availableActions(current).includes(action) || locked.value || pending(id) || blocked()) return
    if (action === 'save' && current.saveMode === 'disk') disconnect?.()
    await submit({ action, id })
  }

  async function retry() {
    const previous = uncertain.value
    if (previous && !unavailable.value) await submit(previous.change, previous.requestId)
  }

  return {
    cluster, operator, unavailable, locked, full, capacityLabel, pending, supportsLive, availableActions, change, retry,
    api, inventory, selected, selectedId, sandboxes, operations, failure, refreshing,
    refresh, submit, submitting, submitError, uncertain,
  }
}
