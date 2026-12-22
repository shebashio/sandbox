import { scoped } from './target'
import { getCurrentScope, onScopeDispose, ref, toValue, watch, type MaybeRefOrGetter, type Ref } from 'vue'
import { getMe } from './client'
import { sessionEnded } from './session'
import type { ErrorBody } from './types'

export type StreamStatus = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed'

/** Handlers by SSE event name; each gets the event's parsed JSON data. */
export type StreamHandlers = Record<string, (data: unknown) => void>

export interface StreamOptions {
  /** Each time a connection opens (first and after every reconnect). Streams replay on reconnect, so clear what they fill here. */
  onOpen?: () => void
  /** The server's `error` event (`{code,message}`), sent before it closes the stream. */
  onServerError?: (err: ErrorBody) => void
}

const MIN_BACKOFF_MS = 1000
const MAX_BACKOFF_MS = 30_000

/**
 * One server-sent event stream with JSON data, reconnecting with backoff
 * whenever the browser gives up on it, and never once the session ended.
 */
export class EventStream {
  readonly status: Ref<StreamStatus> = ref('idle')
  readonly lastError: Ref<string | null> = ref(null)
  private source: EventSource | null = null
  private timer: ReturnType<typeof setTimeout> | null = null
  private backoff = MIN_BACKOFF_MS
  private generation = 0
  private url: string | null = null
  private readonly handlers: StreamHandlers
  private readonly opts: StreamOptions

  constructor(handlers: StreamHandlers, opts: StreamOptions = {}) {
    this.handlers = handlers
    this.opts = opts
  }

  open(url: string): void {
    this.close()
    this.url = url
    this.connect()
  }

  /** Drops the connection now and opens a fresh one. */
  reconnect(): void {
    if (this.url) this.open(this.url)
  }

  close(): void {
    this.generation++
    if (this.timer) clearTimeout(this.timer)
    this.timer = null
    if (this.source) {
      this.source.close()
      this.source = null
    }
    this.status.value = 'closed'
  }

  private connect(): void {
    if (!this.url || sessionEnded.value) return
    if (typeof EventSource === 'undefined') {
      this.status.value = 'closed'
      this.lastError.value = 'This browser cannot open event streams.'
      return
    }
    this.status.value = this.status.value === 'idle' || this.status.value === 'closed' ? 'connecting' : 'reconnecting'
    const es = new EventSource(scoped(this.url), { withCredentials: false })
    this.source = es
    es.onopen = () => {
      if (es !== this.source) return
      this.backoff = MIN_BACKOFF_MS
      this.status.value = 'open'
      this.lastError.value = null
      this.opts.onOpen?.()
    }
    for (const [name, fn] of Object.entries(this.handlers)) {
      if (name === 'error') continue
      es.addEventListener(name, (ev) => {
        if (es !== this.source) return
        const data = (ev as MessageEvent<string>).data
        try {
          fn(JSON.parse(data))
        } catch {
          // A malformed message is dropped, not fatal.
        }
      })
    }
    // `error` is both the server's named event (with data) and the
    // browser's connection-failure event (without).
    es.addEventListener('error', (ev) => {
      if (es !== this.source) return
      if (ev instanceof MessageEvent && typeof ev.data === 'string' && ev.data) {
        let body: ErrorBody = {}
        try {
          body = JSON.parse(ev.data) as ErrorBody
        } catch {
          body = { message: ev.data }
        }
        this.lastError.value = body.message ?? body.code ?? 'stream error'
        this.opts.onServerError?.(body)
        this.retryLater()
        return
      }
      if (es.readyState === EventSource.CLOSED) {
        this.retryLater()
      } else {
        // The browser is retrying by itself.
        this.status.value = 'reconnecting'
      }
    })
  }

  private retryLater(): void {
    if (this.source) {
      this.source.close()
      this.source = null
    }
    this.status.value = 'reconnecting'
    if (this.timer) clearTimeout(this.timer)
    const wait = this.backoff
    this.backoff = Math.min(this.backoff * 2, MAX_BACKOFF_MS)
    this.timer = setTimeout(() => {
      this.timer = null
      const generation = this.generation
      // A refused stream may be an ended session: a 401 here ends it app-wide.
      getMe()
        .catch(() => undefined)
        .finally(() => {
          // The view may have closed or switched targets while /me was in flight.
          if (generation !== this.generation) return
          if (sessionEnded.value) {
            this.close()
            return
          }
          this.connect()
        })
    }, wait)
  }
}

/**
 * Opens an event stream for as long as the calling component (or effect
 * scope) lives. `url` may be reactive: a change reconnects, null closes.
 */
export function useEventStream(
  url: MaybeRefOrGetter<string | null>,
  handlers: StreamHandlers,
  opts: StreamOptions = {},
): { status: Ref<StreamStatus>; lastError: Ref<string | null>; reconnect: () => void } {
  const stream = new EventStream(handlers, opts)
  watch(
    () => toValue(url),
    (u) => {
      if (u) stream.open(u)
      else stream.close()
    },
    { immediate: true },
  )
  if (getCurrentScope()) onScopeDispose(() => stream.close())
  return { status: stream.status, lastError: stream.lastError, reconnect: () => stream.reconnect() }
}
