import { fleetBase, invalidTarget, remote } from './api/target'
import { loadHosts } from './api/hosts'
import { errorMessage } from './api/client'
import { refreshMe, useMe } from './composables/useMe'
import { createApp } from 'vue'
import App from './App.vue'
import { bootstrapSession } from './api/session'
import { makeRouter } from './router'
import './styles/fonts.css'
import './styles/tokens.css'
import './styles/base.css'
import '@xterm/xterm/css/xterm.css'

// The session token must be exchanged and stripped from the URL before the
// router reads (and could record) the address.
await bootstrapSession()

async function start() {
  if (invalidTarget) throw new Error('Invalid fleet address.')
  if (remote) {
    await refreshMe()
    if (useMe().me.value?.mode !== 'local') throw new Error('Remote workspaces require a local controller.')
    const base = fleetBase(remote)
    const { hosts } = await loadHosts()
    if (!hosts.some(h => fleetBase(h) === base)) {
      throw new Error('This host registration is no longer available.')
    }
  }
  createApp(App).use(makeRouter()).mount('#app')
}

try {
  await start()
} catch (error) {
  const root = document.getElementById('app')!
  const panel = document.createElement('main')
  panel.className = 'card card-pad'
  const heading = document.createElement('h1')
  heading.textContent = 'Workspace unavailable'
  const message = document.createElement('p')
  message.textContent = errorMessage(error)
  const link = document.createElement('a')
  link.className = 'btn'
  link.href = '/'
  link.textContent = 'Open controller'
  panel.append(heading, message, link)
  root.replaceChildren(panel)
}
