import { remote, scoped } from './target'
import { markSessionEnded } from './session'
import type { ErrorBody, Me } from './types'

/** A failed API call: the gRPC code name, its message, and the HTTP status (0: no answer). */
export class ApiError extends Error {
  readonly code: string
  readonly status: number

  constructor(code: string, message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.code = code
    this.status = status
  }
}

export type Service = 'Sandboxes' | 'System' | 'Policies' | 'Secrets'

const STATUS_CODES: Record<number, string> = {
  400: 'INVALID_ARGUMENT',
  401: 'UNAUTHENTICATED',
  403: 'PERMISSION_DENIED',
  404: 'NOT_FOUND',
  409: 'ALREADY_EXISTS',
  412: 'FAILED_PRECONDITION',
  429: 'RESOURCE_EXHAUSTED',
  503: 'UNAVAILABLE',
  504: 'DEADLINE_EXCEEDED',
}

/** Headers every mutating request carries (the CSRF guard). */
export const MUTATING_HEADERS: Readonly<Record<string, string>> = {
  'Content-Type': 'application/json',
  'X-SBX-Request': '1',
}

/** Builds an ApiError from a non-2xx response, using its JSON body when it has one. */
export async function errorFrom(res: Response): Promise<ApiError> {
  let body: ErrorBody = {}
  try {
    const text = await res.text()
    if (text) body = JSON.parse(text) as ErrorBody
  } catch {
    // Not JSON (a proxy's error page): fall back to the status.
  }
  const code =
    typeof body.code === 'string' && body.code ? body.code : (STATUS_CODES[res.status] ?? 'INTERNAL')
  const message =
    typeof body.message === 'string' && body.message
      ? body.message
      : res.statusText || `request failed (${res.status})`
  return new ApiError(code, message, res.status)
}

async function send(url: string, init: RequestInit): Promise<Response> {
  let res: Response
  try {
    res = await fetch(scoped(url), { credentials: 'same-origin', ...init })
  } catch {
    throw new ApiError('UNAVAILABLE', remote ? 'The controller did not answer. Check your connection and try again.' : 'The sandbox server did not answer. Is `sbx web` still running?', 0)
  }
  if (res.status === 401) markSessionEnded()
  if (!res.ok) throw await errorFrom(res)
  return res
}

async function json<T>(res: Response): Promise<T> {
  // The transport can drop after the headers arrive, before the body is complete.
  const text = await res.text().catch(() => {
    throw new ApiError('UNAVAILABLE', 'The connection closed before the response was complete.', 0)
  })
  if (!text) return {} as T
  try {
    return JSON.parse(text) as T
  } catch {
    throw new ApiError('INTERNAL', 'The server sent a reply that is not JSON.', res.status)
  }
}

export interface RpcOptions {
  /** Extra query parameters (e.g. hosted Create's `repository`). */
  query?: Record<string, string>
  signal?: AbortSignal
}

/**
 * Calls `POST /api/v1/rpc/{service}/{method}` with a proto3 JSON body and
 * returns the proto3 JSON reply. Throws ApiError on failure; a 401 also
 * ends the session for the whole app.
 */
export async function rpc<T, B extends object = object>(
  service: Service,
  method: string,
  body: B = {} as B,
  opts: RpcOptions = {},
): Promise<T> {
  let url = `/api/v1/rpc/${service}/${encodeURIComponent(method)}`
  if (opts.query && Object.keys(opts.query).length > 0) {
    url += `?${new URLSearchParams(opts.query).toString()}`
  }
  const init: RequestInit = {
    method: 'POST',
    headers: { ...MUTATING_HEADERS },
    body: JSON.stringify(body),
  }
  if (opts.signal) init.signal = opts.signal
  return json<T>(await send(url, init))
}

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE'

/**
 * Calls a JSON endpoint of the web API outside `/rpc` (`/me`, the hosted
 * admin API). Mutating methods carry the CSRF header and a JSON body (`{}`
 * when none is given). Throws ApiError like `rpc`.
 */
export async function request<T>(
  method: HttpMethod,
  path: string,
  body?: object,
  opts: { signal?: AbortSignal; keepalive?: boolean; expectedStatus?: number; cache?: RequestCache } = {},
): Promise<T> {
  const init: RequestInit =
    method === 'GET'
      ? { method, headers: { Accept: 'application/json' } }
      : { method, headers: { ...MUTATING_HEADERS }, body: JSON.stringify(body ?? {}) }
  if (opts.signal) init.signal = opts.signal
  if (opts.keepalive) init.keepalive = true
  if (opts.cache) init.cache = opts.cache
  const response = await send(path, init)
  if (opts.expectedStatus !== undefined && response.status !== opts.expectedStatus) {
    throw new ApiError('INTERNAL', 'Unexpected response from the server.', response.status)
  }
  return json<T>(response)
}

/** `GET /api/v1/me`: who is signed in and in which mode. */
export async function getMe(): Promise<Me> {
  return request<Me>('GET', '/api/v1/me')
}

/** A message fit for a toast from anything a call threw. */
export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message
  if (e instanceof Error) return e.message
  return String(e)
}
