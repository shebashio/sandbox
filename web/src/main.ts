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

const app = createApp(App)
app.use(makeRouter())
app.mount('#app')
