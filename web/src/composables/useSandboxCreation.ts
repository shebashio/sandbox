import { ref } from 'vue'
import { ApiError, errorMessage, request } from '../api/client'
import type { CreateRequest, Sandbox } from '../api/types'

const path = '/api/v1/creations'
export const stages = ['List', 'Create', 'Start'] as const
type ActiveStage = typeof stages[number]
interface Job {
  id: string
  template: string
  startedAtMs: number
  stage: ActiveStage | 'Done' | 'Failed'
  progressUnavailable?: boolean
  downloadedBytes: number
  totalBytes: number
  sandbox?: Required<Pick<Sandbox, 'id' | 'name' | 'state' | 'reused'>>
  error?: string
  cloneQueued: boolean
}

interface Result {
  jobId?: string
  sandbox?: Job['sandbox']
  error?: string
  message?: string
  cloneQueued?: boolean
}

// The app owns tracking. A dialog only owns navigation for its own, still-visible submission.
export const creation = ref<{
  job?: Job & { stage: ActiveStage }
  background: boolean
  reconnecting: boolean
  notice?: string
} | null>(null)
export const lastCreation = ref<Result | null>(null)
let tracker: AbortController | undefined

// Job IDs are random and scoped by the server. Never persist a workspace, tenant,
// repository, sandbox name or failure message in the browser.
const seenKey = 'sbx.creation.seen'
function seenIds() {
  try { return (localStorage.getItem(seenKey) ?? '').split(',').filter(Boolean) }
  catch { return [] }
}
export function markSeen(id?: string) {
  if (!id) return
  try { localStorage.setItem(seenKey, [...seenIds().filter(item => item !== id).slice(-31), id].join(',')) }
  catch { /* Storage may be disabled. Tracking still works in memory. */ }
}

export function stopTracking() {
  tracker?.abort()
  tracker = undefined
  creation.value = null
  lastCreation.value = null
}

function validate(job: Job, id?: string): Job {
  const count = (n: number) => Number.isSafeInteger(n) && n >= 0
  if (typeof job?.id !== 'string' || !/^[a-f0-9]{32}$/.test(job.id) || (id && job.id !== id)
    || ![...stages, 'Done', 'Failed'].includes(job.stage) || typeof job.template !== 'string'
    || !count(job.startedAtMs) || !count(job.downloadedBytes) || !count(job.totalBytes)
    || typeof job.cloneQueued !== 'boolean' || (job.error != null && typeof job.error !== 'string')
    || (job.stage === 'Done' && !job.sandbox)
    || (job.sandbox && (typeof job.sandbox.id !== 'string' || !job.sandbox.id || typeof job.sandbox.name !== 'string'
      || typeof job.sandbox.reused !== 'boolean' || typeof job.sandbox.state !== 'string'))) {
    throw Error('Invalid creation status. Check Sandboxes before trying again.')
  }
  return job
}

function delay(ms: number, signal: AbortSignal) {
  return new Promise<void>(resolve => {
    const finish = () => {
      clearTimeout(timer)
      signal.removeEventListener('abort', finish)
      resolve()
    }
    const timer = setTimeout(finish, ms)
    signal.addEventListener('abort', finish, { once: true })
  })
}

// Retry only reads, including the initial lookup. Keep the last good counters
// visible during an outage and never switch job IDs mid-poll.
async function readJob(signal: AbortSignal, id?: string): Promise<Job | null> {
  let backoff = 1000
  while (!signal.aborted) {
    try {
      const options = { signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]), cache: 'no-store' } as const
      if (id) return validate(await request<Job>('GET', path + '/' + id, undefined, options), id)
      const data = await request<{ job: Job | null }>('GET', path, undefined, options)
      return data.job === null ? null : validate(data.job)
    } catch (e) {
      if (signal.aborted) return null
      if (!(e instanceof ApiError) || (e.status > 0 && e.status < 500 && ![408, 429].includes(e.status))) throw e
      if (creation.value) creation.value.reconnecting = true
      await delay(backoff, signal)
      backoff = Math.min(8000, backoff * 2)
    }
  }
  return null
}

function result(job: Job): Result {
  const { sandbox, cloneQueued } = job
  const label = sandbox?.name || sandbox?.id
  const info = { jobId: job.id, sandbox, cloneQueued }
  if (job.stage === 'Failed') return { ...info, error: job.error || 'Sandbox setup failed.' }
  if (sandbox?.reused) return { ...info, message: 'Existing sandbox ' + label + ' is unchanged.' }
  if (cloneQueued) return { ...info, message: 'Created ' + label + '. Startup and repository clone queued.' }
  return { ...info, message: 'Created and started ' + label + '.' }
}

async function track(signal: AbortSignal, initial?: Job): Promise<Result | undefined> {
  let job = initial ?? await readJob(signal)
  while (job && !signal.aborted) {
    if (job.stage === 'Done' || job.stage === 'Failed') return result(job)
    creation.value = {
      job: { ...job, stage: job.stage },
      background: creation.value?.background ?? true,
      notice: creation.value?.notice,
      reconnecting: false,
    }
    await delay(1000, signal)
    job = await readJob(signal, job.id)
  }
}

export async function restoreCreation() {
  if (creation.value) return
  stopTracking()
  tracker = new AbortController()
  const { signal } = tracker
  try {
    const outcome = await track(signal)
    if (!signal.aborted && outcome?.jobId && !seenIds().includes(outcome.jobId)) lastCreation.value = outcome
  } catch (e) {
    if (!signal.aborted) lastCreation.value = { error: 'Could not restore sandbox setup. ' + errorMessage(e) }
  } finally {
    if (!signal.aborted) creation.value = null
  }
}

export async function submitCreation(body: CreateRequest, repository?: string): Promise<Result | undefined> {
  if (creation.value) return
  stopTracking()
  tracker = new AbortController()
  const { signal } = tracker
  creation.value = { background: false, reconnecting: false }
  let outcome: Result | undefined
  try {
    let initial: Job | undefined
    try {
      const url = repository ? path + '?' + new URLSearchParams({ repository }) : path
      initial = validate(await request<Job>('POST', url, body, {
        keepalive: true, expectedStatus: 202, signal: AbortSignal.timeout(30_000),
      }))
    } catch (e) {
      if (signal.aborted) return
      if (!(e instanceof ApiError)) throw e
      if (e.status === 409) {
        creation.value.notice = 'Another request was already running. Your settings were not submitted.'
      } else if (e.status === 0) {
        // The request may have reached the server even when its response was lost.
        creation.value.notice = 'Could not confirm submission. Check the latest sandbox status before retrying.'
      } else throw e
    }
    if (signal.aborted) return
    outcome = await track(signal, initial)
    if (signal.aborted) return
    if (!initial) {
      // A lookup alone cannot prove that this dialog submitted the job.
      if (outcome?.jobId && seenIds().includes(outcome.jobId)) outcome = undefined
      outcome = { ...outcome, error: outcome?.error || creation.value.notice }
    }
  } catch (e) {
    outcome = { error: errorMessage(e) }
  }
  if (signal.aborted || !outcome) return
  const background = creation.value.background
  creation.value = null
  if (background) {
    lastCreation.value = outcome
    // A still-mounted dialog can retain its failed draft without navigating.
    return outcome.error ? outcome : undefined
  }
  markSeen(outcome.jobId)
  return outcome
}
