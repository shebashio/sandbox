import { scoped } from './target'
import type { Terminal } from '@xterm/xterm'
import type { TerminalServerMessage } from './types'

export type TerminalMode = 'attach' | 'shell'

export interface TerminalEvents {
  onStarted?: (pid: number) => void
  onExit?: (code: number, signal: number) => void
  onError?: (message: string) => void
  /** The socket closed (after an exit, an error, or a dropped connection). */
  onClose?: (ev: { code: number; reason: string; exited: boolean }) => void
}

export interface TerminalConnection {
  resize(cols: number, rows: number): void
  signal(signal: number): void
  eof(): void
  close(): void
}

/** ws(s)://<this host>/api/v1/terminal/{sandbox}?mode=&cols=&rows= */
export function terminalUrl(
  loc: Pick<Location, 'protocol' | 'host'>,
  sandbox: string,
  mode: TerminalMode,
  cols: number,
  rows: number,
): string {
  const scheme = loc.protocol === 'https:' ? 'wss:' : 'ws:'
  const q = new URLSearchParams({ mode, cols: String(cols), rows: String(rows) })
  return `${scheme}//${loc.host}${scoped("/api/v1/terminal/")}${encodeURIComponent(sandbox)}?${q.toString()}`
}

/** Parses one text frame from the server; null when it is not one we know. */
export function parseControl(text: string): TerminalServerMessage | null {
  try {
    const m = JSON.parse(text) as { type?: unknown }
    if (m && (m.type === 'started' || m.type === 'exit' || m.type === 'error')) {
      return m as TerminalServerMessage
    }
  } catch {
    // ignore
  }
  return null
}

/**
 * Bridges an xterm.js terminal to the terminal WebSocket: keystrokes go up
 * as binary frames, output comes down as binary frames, and size changes
 * go up as `resize` control frames.
 */
export function connectTerminal(
  term: Terminal,
  sandbox: string,
  mode: TerminalMode,
  events: TerminalEvents = {},
): TerminalConnection {
  const ws = new WebSocket(terminalUrl(window.location, sandbox, mode, term.cols, term.rows))
  ws.binaryType = 'arraybuffer'
  const encoder = new TextEncoder()
  let exited = false

  const control = (msg: object): void => {
    if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg))
  }

  const dataSub = term.onData((d) => {
    if (ws.readyState === WebSocket.OPEN) ws.send(encoder.encode(d))
  })
  const binarySub = term.onBinary((d) => {
    if (ws.readyState !== WebSocket.OPEN) return
    const bytes = new Uint8Array(d.length)
    for (let i = 0; i < d.length; i++) bytes[i] = d.charCodeAt(i) & 0xff
    ws.send(bytes)
  })
  const resizeSub = term.onResize(({ cols, rows }) => control({ type: 'resize', cols, rows }))

  ws.onmessage = (ev: MessageEvent<ArrayBuffer | string>) => {
    if (typeof ev.data === 'string') {
      const m = parseControl(ev.data)
      if (!m) return
      if (m.type === 'started') events.onStarted?.(m.pid ?? 0)
      else if (m.type === 'exit') {
        exited = true
        events.onExit?.(m.code ?? 0, m.signal ?? 0)
      } else events.onError?.(m.message ?? 'terminal error')
      return
    }
    term.write(new Uint8Array(ev.data))
  }
  ws.onclose = (ev) => {
    dataSub.dispose()
    binarySub.dispose()
    resizeSub.dispose()
    events.onClose?.({ code: ev.code, reason: ev.reason, exited })
  }

  return {
    resize: (cols, rows) => control({ type: 'resize', cols, rows }),
    signal: (signal) => control({ type: 'signal', signal }),
    eof: () => control({ type: 'eof' }),
    close: () => {
      if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) ws.close(1000, 'closed')
    },
  }
}
