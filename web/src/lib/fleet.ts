import type { ListRequest } from '../api/types'

// POSIX shell single quoting, including literal apostrophes. Use --flag=value
// so a leading dash in a search string cannot become another option.
function quote(value: string): string {
  return /^[a-zA-Z0-9_./:@-]+$/.test(value) ? value : "'" + value.replaceAll("'", "'\\''") + "'"
}

export function listCommand(query: ListRequest): string {
  const parts = ['sbx ls']
  if (query.state) parts.push('--state=' + query.state.slice(6).toLowerCase())
  if (query.template) parts.push('--template=' + quote(query.template))
  if (query.policy) parts.push('--policy=' + quote(query.policy))
  if (query.search) parts.push('--search=' + quote(query.search))
  return parts.join(' ')
}
