import { ref, watch } from 'vue'
import { rpc } from '../api/client'
import type { RemoveResponse, Sandbox } from '../api/types'
import { useAction } from './useAction'
import { confirm } from './useConfirm'
import { useStats } from './useStats'

export type Busy = 'starting' | 'stopping' | 'removing'

/** One shared map of in-flight lifecycle actions, so list and details agree. */
const busy = ref<Record<string, Busy>>({})

export function useSandboxActions() {
  const { sandboxes } = useStats()
  const { run } = useAction()

  // A sandbox that went away or reached a settled state is no longer busy.
  watch(sandboxes, (list) => {
    const next: Record<string, Busy> = {}
    for (const [id, what] of Object.entries(busy.value)) {
      const s = list.find((x) => x.id === id)
      if (!s) continue
      if (what === 'starting' && s.state === 'STATE_RUNNING') continue
      if (what === 'stopping' && (s.state === 'STATE_STOPPED' || s.state === 'STATE_ERROR')) continue
      next[id] = what
    }
    busy.value = next
  })

  const mark = (id: string, what: Busy | null) => {
    const next = { ...busy.value }
    if (what) next[id] = what
    else delete next[id]
    busy.value = next
  }

  async function start(s: Sandbox) {
    const id = s.id ?? ''
    mark(id, 'starting')
    const r = await run(`start:${id}`, () => rpc<Sandbox>('Sandboxes', 'Start', { sandbox: id }), `Started ${s.name}`)
    if (!r.ok) mark(id, null)
  }

  async function stop(s: Sandbox) {
    const id = s.id ?? ''
    mark(id, 'stopping')
    const r = await run(`stop:${id}`, () => rpc<Sandbox>('Sandboxes', 'Stop', { sandbox: id }), `Stopped ${s.name}`)
    if (!r.ok) mark(id, null)
  }

  async function remove(s: Sandbox): Promise<boolean> {
    const running = s.state === 'STATE_RUNNING' || s.state === 'STATE_STARTING'
    const ok = await confirm({
      title: `Remove ${s.name}?`,
      message: `${running ? 'It will be stopped first. ' : ''}Its disks, checkpoints, ports and own secrets are deleted. The workspace folder on the host is not touched. This cannot be undone.`,
      detail: s.name ?? '',
      confirmLabel: 'Remove sandbox',
      danger: true,
    })
    if (!ok) return false
    const id = s.id ?? ''
    mark(id, 'removing')
    const r = await run(
      `rm:${id}`,
      () => rpc<RemoveResponse>('Sandboxes', 'Remove', { sandbox: id, force: running }),
      `Removed ${s.name}`,
    )
    if (!r.ok) mark(id, null)
    return r.ok
  }

  return { busy, start, stop, remove }
}
