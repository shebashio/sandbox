import { ref, readonly } from 'vue'

/** Set once any call answers 401: the app then shows only the "session ended" page. */
const ended = ref(false)

export const sessionEnded = readonly(ended)

export function markSessionEnded(): void {
  ended.value = true
}

/** Tests only. */
export function resetSessionState(): void {
  ended.value = false
}

/** Did this page load arrive with a local session token? (Hints local mode.) */
let hadToken = false

export function arrivedWithToken(): boolean {
  return hadToken
}

const TOKEN_KEY = 't'

/**
 * Local `sbx web` opens `/#t=<token>`. Exchange the token for the session
 * cookie, then strip the fragment so the token is not left in the address
 * bar or history. Runs before the router starts. The fragment is removed
 * even when the exchange fails: a token must never linger in the URL.
 */
export async function bootstrapSession(
  loc: Pick<Location, 'hash' | 'pathname' | 'search'> = window.location,
  hist: Pick<History, 'replaceState' | 'state'> = window.history,
  doFetch: typeof fetch = fetch,
): Promise<void> {
  const hash = loc.hash.startsWith('#') ? loc.hash.slice(1) : loc.hash
  if (!hash) return
  const params = new URLSearchParams(hash)
  const token = params.get(TOKEN_KEY)
  if (token === null) return
  hadToken = true
  params.delete(TOKEN_KEY)
  const rest = params.toString()
  hist.replaceState(hist.state, '', loc.pathname + loc.search + (rest ? `#${rest}` : ''))
  if (!token) return
  try {
    const res = await doFetch('/api/v1/session', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json', 'X-SBX-Request': '1' },
      body: JSON.stringify({ token }),
    })
    if (res.status === 401) markSessionEnded()
  } catch {
    // Network failure: later calls will report it.
  }
}
