import { invalidTarget, remote } from '../api/target'
import type { ListRequest } from '../api/types'

// POSIX shell single quoting, including literal apostrophes. Use --flag=value
// so a leading dash in a search string cannot become another option.
function quote(value: string): string {
  return /^[a-zA-Z0-9_./:@-]+$/.test(value) ? value : "'" + value.replaceAll("'", "'\\''") + "'"
}

export function hostCommand(command: 'ls' | 'doctor'): string {
  if (invalidTarget) throw new Error('Invalid fleet address.')
  if (!remote) return `sbx ${command}`
  return `sbx --host ${quote(remote.name)} --host-generation ${quote(remote.generation)} ${command}`
}

export function listCommand(query: ListRequest): string {
  const parts = [hostCommand('ls')]
  if (query.state) parts.push('--state=' + quote(query.state.slice(6).toLowerCase()))
  if (query.template) parts.push('--template=' + quote(query.template))
  if (query.policy) parts.push('--policy=' + quote(query.policy))
  if (query.search) parts.push('--search=' + quote(query.search))
  return parts.join(' ')
}
