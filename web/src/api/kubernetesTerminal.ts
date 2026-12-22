import type { Terminal } from '@xterm/xterm'

const maxBytes = 4096
const encoder = new TextEncoder()
const dimension = (n: number) => Math.max(2, Math.min(500, n))

type ServerFrame = { ready: true } | { data: Uint8Array } | { exit: number } | { error: string }

function parseFrame(data: unknown): ServerFrame | undefined {
  if (typeof data !== 'string' || data.length > 8192) return
  try {
    const msg = JSON.parse(data)
    if (!msg || typeof msg !== 'object' || Object.keys(msg).length !== 1) return
    if (msg.ready === true) return { ready: true }
    if (Number.isSafeInteger(msg.exit)) return { exit: msg.exit }
    if (typeof msg.error === 'string' && msg.error) return { error: msg.error }
    if (typeof msg.data !== 'string') return
    const raw = atob(msg.data)
    if (raw.length <= maxBytes && btoa(raw) === msg.data) {
      return { data: Uint8Array.from(raw, c => c.charCodeAt(0)) }
    }
  } catch {
    // Do not expose malformed JSON or base64 in the UI.
  }
}

interface TerminalEvents {
  ready(): void
  ended(result: { exit?: number; error?: string }): void
}

// Kubernetes uses text frames for both controls and bytes. Never decode PTY
// output as individual UTF-8 strings: a character can span several frames.
export function connectClusterTerminal(socket: WebSocket, term: Terminal, events: TerminalEvents, agent?: 'claude' | 'codex' | 'gemini') {
  let ready = false
  let ended = false
  const timeout = window.setTimeout(() => finish({ error: 'Terminal connection timed out.' }), 45_000)

  function send(frame: object) {
    if (ready && !ended && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify(frame))
  }
  function input(bytes: Uint8Array) {
    for (let i = 0; i < bytes.length; i += maxBytes) {
      send({ data: btoa(String.fromCharCode(...bytes.subarray(i, i + maxBytes))) })
    }
  }
  function resize({ cols, rows }: { cols: number; rows: number }) {
    if (Number.isInteger(cols) && Number.isInteger(rows)) {
      send({ cols: dimension(cols), rows: dimension(rows) })
    }
  }
  const subscriptions = [
    term.onData(text => input(encoder.encode(text))),
    term.onBinary(text => input(Uint8Array.from(text, c => c.charCodeAt(0)))),
    term.onResize(resize),
  ]

  function finish(result: { exit?: number; error?: string }) {
    if (ended) return
    ended = true
    window.clearTimeout(timeout)
    subscriptions.forEach(sub => sub.dispose())
    socket.onmessage = socket.onclose = socket.onerror = null
    if (socket.readyState === WebSocket.CONNECTING || socket.readyState === WebSocket.OPEN) socket.close()
    events.ended(result)
  }

  socket.onerror = () => finish({ error: 'Terminal connection failed.' })
  socket.onclose = () => finish({ error: 'Terminal connection closed unexpectedly.' })
  socket.onmessage = ({ data }) => {
    if (ended) return
    const frame = parseFrame(data)
    if (frame) {
      if ('error' in frame) return finish(frame)
      if (!ready && 'ready' in frame) {
        window.clearTimeout(timeout)
        ready = true
        resize(term)
        // Only send a fixed command on an explicit launch, after PTY readiness.
        if (agent === 'claude') input(encoder.encode('exec claude\r'))
        if (agent === 'codex') input(encoder.encode('exec codex\r'))
        if (agent === 'gemini') input(encoder.encode('exec gemini\r'))
        return events.ready()
      }
      if (ready && 'exit' in frame) return finish(frame)
      if (ready && 'data' in frame) return term.write(frame.data)
    }
    finish({ error: 'Invalid terminal response.' })
  }
  return () => finish({})
}
